//! The Google Cloud profiles of this computer for an AI client: which names it can give as `google_cloud_profile`, and a proposal to
//! point one at a gcloud folder or to forget it, which the person always decides in Lunport's window. None of them answers a folder or an
//! account: the client gives a folder it knows, and only the window shows the one a profile had.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use serde::Deserialize;
use serde_json::{json, Value};

use super::management::{active, live};
use super::records::RequestContext;
use super::tunnels::{enabled_policy, safe};
use super::{activity, proposal_kinds, unix_ms, ApprovalDecision, McpAuditEntry, McpHostProposal, McpPendingRequest, McpRuntime};
use crate::gcp::auth;
use crate::gcp::profiles::{typed_folder, Profiles};
use crate::session::connect::CancelToken;
use crate::sync::{env::SyncEnv, google_profiles, record_runtime};

const SETTINGS_ONLY: &str = "Provide the profile's settings only: name and folder.";
const NAME_ONLY: &str = "remove_google_cloud_profile accepts only the profile's name.";
const FOLDER_CHANGED: &str = "The gcloud folder changed while the request waited; propose it again.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetInput {
    name: String,
    folder: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveInput {
    name: String,
}

/// What a proposal says to the client, and its outcome in the audit log.
struct Words {
    timed_out: &'static str,
    canceled: &'static str,
    denied: &'static str,
    done: &'static str,
    saved: &'static str,
    not_saved: &'static str,
}

const SET_WORDS: Words = Words {
    timed_out: "Google Cloud profile approval timed out.",
    canceled: "The Google Cloud profile proposal was canceled.",
    denied: "The Google Cloud profile proposal was denied.",
    done: "Profile saved on this computer. Name it as google_cloud_profile in a host's transport or a Cloud SQL database.",
    saved: "google_profile_set",
    not_saved: "google_profile_not_set",
};
const REMOVE_WORDS: Words = Words {
    timed_out: "Google Cloud profile removal approval timed out.",
    canceled: "Google Cloud profile removal was canceled.",
    denied: "Google Cloud profile removal was denied.",
    done: "Profile removed from this computer. Its gcloud folder, its sign-ins and the hosts and databases that name it stay.",
    saved: "google_profile_removed",
    not_saved: "google_profile_not_removed",
};

/// A change of the folder `name` stands for on this computer.
struct Edit {
    name: String,
    before: Option<PathBuf>,
    /// The folder it is to stand for; none to forget the profile.
    after: Option<PathBuf>,
}

fn status(folder: &Path) -> &'static str {
    if folder.is_dir() { "ready" } else { "folder_missing" }
}

/// `list_google_cloud_profiles`: the default profile, whose name is null, and the named ones of this computer. A profile that only a
/// record names is not listed: the record may be of a host this client may not use.
pub(super) fn list(runtime: &McpRuntime, input: &Value) -> Result<Value, String> {
    enabled_policy(runtime)?;
    if input.as_object().is_some_and(|input| !input.is_empty()) {
        return Err("list_google_cloud_profiles takes no arguments.".into());
    }
    let profiles = Profiles::of_this_computer();
    let default = json!({"name": null, "status": status(profiles.default_dir())});
    let named = profiles.named().map_err(|error| error.to_string())?;
    let named = named.iter().map(|profile| json!({"name": safe(&profile.name), "status": status(&profile.dir)}));
    Ok(json!({"profiles": std::iter::once(default).chain(named).collect::<Vec<_>>()}))
}

/// `set_google_cloud_profile`: a new profile, or another gcloud folder for one this computer has, with the person's consent.
pub(super) fn set(
    env: &SyncEnv,
    runtime: &McpRuntime,
    input: &Value,
    context: RequestContext,
    cancel: &CancelToken,
    approve: &(dyn Fn(&McpPendingRequest) -> ApprovalDecision + Sync),
) -> Result<Value, String> {
    enabled_policy(runtime)?;
    let SetInput { name, folder } = serde_json::from_value(input.clone()).map_err(|_| SETTINGS_ONLY.to_string())?;
    let name = name.trim().to_string();
    let folder = typed_folder(&folder, dirs::home_dir().as_deref());
    let profiles = Profiles::of_this_computer();
    // What the save would refuse is refused before the window.
    let before = profiles.check(&name, &folder)?;
    if before.as_ref() == Some(&folder) {
        return Err("Nothing would change.".into());
    }
    let kind = if before.is_some() { proposal_kinds::CHANGE_GOOGLE_PROFILE } else { proposal_kinds::ADD_GOOGLE_PROFILE };
    change(env, runtime, &profiles, context, cancel, approve, Edit { name, before, after: Some(folder) }, kind, &SET_WORDS)
}

/// `remove_google_cloud_profile`: this computer forgets the folder of a profile, with the person's consent.
pub(super) fn remove(
    env: &SyncEnv,
    runtime: &McpRuntime,
    input: &Value,
    context: RequestContext,
    cancel: &CancelToken,
    approve: &(dyn Fn(&McpPendingRequest) -> ApprovalDecision + Sync),
) -> Result<Value, String> {
    enabled_policy(runtime)?;
    let RemoveInput { name } = serde_json::from_value(input.clone()).map_err(|_| NAME_ONLY.to_string())?;
    let name = name.trim().to_string();
    let profiles = Profiles::of_this_computer();
    let named = profiles.named().map_err(|error| error.to_string())?;
    let Some(profile) = named.into_iter().find(|profile| profile.name == name) else {
        return Err("This computer has no Google Cloud profile of that name; list_google_cloud_profiles lists them.".into());
    };
    let edit = Edit { name, before: Some(profile.dir), after: None };
    change(env, runtime, &profiles, context, cancel, approve, edit, proposal_kinds::REMOVE_GOOGLE_PROFILE, &REMOVE_WORDS)
}

/// The folder links lead to, when it is another than the one named.
fn resolved(folder: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(folder).ok().filter(|real| real != folder)
}

/// The rows of the window: the folder as `old → new`, where its links lead, whose sign-in an unnamed account stands for there, and how many
/// records the change reaches. Only the person sees them.
fn rows(edit: &Edit, uses: usize) -> Vec<(String, String)> {
    let shown = |folder: &Path| folder.display().to_string();
    let active = |folder: &Path| auth::active_account(folder).unwrap_or_else(|| "None".into());
    let (folder, account) = match (&edit.before, &edit.after) {
        (Some(before), Some(after)) => {
            let (was, is) = (active(before), active(after));
            (format!("{} → {}", shown(before), shown(after)), if was == is { is } else { format!("{was} → {is}") })
        }
        (Some(only), None) | (None, Some(only)) => (shown(only), active(only)),
        (None, None) => Default::default(),
    };
    let mut rows = vec![("gcloud folder".to_string(), folder)];
    if let Some(real) = edit.after.as_deref().and_then(resolved) {
        rows.push(("Resolves to".into(), shown(&real)));
    }
    rows.push(("Active account".into(), account));
    if uses > 0 {
        rows.push(("Used by".into(), format!("{uses} saved {}", if uses == 1 { "host, database or search scope" } else { "hosts, databases and search scopes" })));
    }
    rows
}

/// Shows a change of a profile in the window and saves it on consent, in Auto-log mode too, if the profile and the folder are still
/// what the window showed.
#[allow(clippy::too_many_arguments)]
fn change(
    env: &SyncEnv,
    runtime: &McpRuntime,
    profiles: &Profiles,
    mut context: RequestContext,
    cancel: &CancelToken,
    approve: &(dyn Fn(&McpPendingRequest) -> ApprovalDecision + Sync),
    edit: Edit,
    kind: &str,
    words: &Words,
) -> Result<Value, String> {
    let mode = enabled_policy(runtime)?.approval_mode;
    let state = record_runtime::snapshot(env).map_err(|error| error.to_string())?.0;
    let uses = google_profiles::uses(&state).get(&edit.name).copied().unwrap_or_default();
    // No host's AI access is part of this request: only turning AI access off, or changing its mode, withdraws it.
    let _active = active(runtime, &mut context, &format!("google-profile:{}", edit.name), cancel)?;
    live(runtime, mode, cancel)?;
    let leads_to = edit.after.as_deref().and_then(resolved);
    let request = McpPendingRequest {
        host_proposal: Some(McpHostProposal { kind: kind.into(), settings: rows(&edit, uses) }),
        id: context.id.clone(),
        alias: edit.name.clone(),
        requested_by: context.requested_by.clone(),
        requester_id: context.requester_id.clone(),
        client_info: context.client_info.clone(),
        requested_at_ms: unix_ms(),
        ..Default::default()
    };
    let mut decision = None;
    let result = (|| {
        let decided = approve(&request);
        decision = Some(decided);
        match decided {
            ApprovalDecision::Allow => {}
            ApprovalDecision::TimedOut => return Err(words.timed_out.to_string()),
            ApprovalDecision::Cancel => return Err(words.canceled.into()),
            ApprovalDecision::Deny | ApprovalDecision::AllowWithAccess => return Err(words.denied.into()),
        }
        live(runtime, mode, cancel)?;
        if edit.after.as_deref().and_then(resolved) != leads_to {
            return Err(FOLDER_CHANGED.into());
        }
        profiles.change(&edit.name, edit.before.as_deref(), edit.after.as_deref())?;
        // The Google Cloud page reads the profiles again.
        env.events.status();
        let profile = edit.after.as_deref().map(|folder| json!({"name": safe(&edit.name), "status": status(folder)}));
        Ok(json!({"profile": profile, "message": words.done}))
    })();
    runtime.record(McpAuditEntry {
        at_ms: request.requested_at_ms,
        completed_at_ms: unix_ms(),
        id: context.id,
        client: "mcp".into(),
        google_cloud_profile: Some(edit.name.clone()),
        mode,
        requested_by: context.requested_by,
        requester_id: context.requester_id,
        client_info: context.client_info,
        outcome: if result.is_ok() { words.saved } else { words.not_saved }.into(),
        review: decision.and_then(activity::review_of),
        stop: result.as_ref().err().map(|error| activity::stop_for(error, decision, None, runtime.withdrawn(mode, cancel))),
        ..Default::default()
    });
    result
}

pub(super) fn tool_definitions() -> Vec<Value> {
    let name = json!({"type":"string","maxLength":64,"description":"The profile's exact name. It syncs with the hosts and databases that use it, so give it the same name on each computer."});
    vec![
        json!({"name":"list_google_cloud_profiles","title":"List Google Cloud profiles","description":"List the Google Cloud profiles of this computer by the names google_cloud_profile takes: null is the default one, gcloud's own folder. status is ready, or folder_missing when the gcloud folder is not there. Never returns a folder or an account.","inputSchema":{"type":"object","properties":{},"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"set_google_cloud_profile","title":"Propose a Google Cloud profile","description":"Propose a named Google Cloud profile on this computer: an existing gcloud configuration folder, such as the one CLOUDSDK_CONFIG selects in a project, whose sign-ins hosts and Cloud SQL databases can use beside the default one's. A name this computer has gets the new folder instead. Lunport always asks the user, including in Auto-log mode; it copies and changes nothing in the folder. To use the profile, name it as google_cloud_profile in set_transport, create_database or update_database. Once a host or database is saved with a named profile, older Lunport releases can no longer sync or open that library.","inputSchema":{"type":"object","properties":{"name":name.clone(),"folder":{"type":"string","description":"The gcloud configuration folder, by its full path or starting with ~/. Environment variables are not expanded."}},"required":["name","folder"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"remove_google_cloud_profile","title":"Remove a Google Cloud profile","description":"Propose that this computer forgets a named Google Cloud profile's folder. The folder, its sign-ins and the hosts and databases that name the profile stay, but those cannot connect here until the profile has a folder again. Lunport always asks the user, including in Auto-log mode.","inputSchema":{"type":"object","properties":{"name":name},"required":["name"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":true,"openWorldHint":false}}),
    ]
}

#[cfg(test)]
#[path = "google_profiles_tests.rs"]
mod tests;
