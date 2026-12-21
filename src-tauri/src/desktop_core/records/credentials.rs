use super::*;
use crate::sync::{
    central::{credentials::Background, passwords},
    record_groups,
};
use crate::desktop_core::groups::HostGroupDestination;
use std::{cell::RefCell, sync::Arc};
use zeroize::Zeroizing;

#[derive(Clone)]
pub enum HostAuthentication {
    Keep,
    Password,
    Interactive,
    Key(Arc<KeySummary>),
    #[doc(hidden)]
    RepairKey {
        expected: Arc<KeySummary>,
        replacement: Arc<KeySummary>,
    },
}
impl HostAuthentication {
    pub(super) fn from_key(key: Option<&KeySummary>) -> Self {
        key.map_or(Self::Keep, |k| Self::Key(Arc::new(k.clone())))
    }
}
pub struct HostPasswordValue(Zeroizing<String>);
impl HostPasswordValue {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
    pub(super) fn into_secret(self) -> Zeroizing<String> {
        self.0
    }
    pub(super) fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Clone)]
pub struct HostPasswordTarget {
    id: String,
    revision: RecordRevision,
    generation: u64,
    invocation: Option<Invocation>,
}
impl HostPasswordTarget {
    pub fn host_id(&self) -> &str {
        &self.id
    }

    pub(super) fn is_for(&self, host: &EditableHost) -> bool {
        self.id == host.id && self.revision == host.revision && self.generation == host.generation
    }
}

impl DesktopCore {
    pub fn host_password_status(&self, host: &EditableHost) -> Result<bool, String> {
        let guard = Background(self.credentials.as_ref());
        let env = self.env(&guard);
        passwords::read(&env, &host.id)
            .map(|v| v.is_some())
            .map_err(|_| "The saved password status is unavailable.".into())
    }
    pub fn change_host_password(
        &self,
        target: &HostPasswordTarget,
        value: Option<HostPasswordValue>,
    ) -> Result<(), String> {
        self.with_edit_env(|env| {
            passwords::change(
                env,
                &target.id,
                &target.revision,
                target.generation,
                target.invocation.as_ref(),
                value.as_ref().map(HostPasswordValue::as_str),
            )
        })
        .map_err(|_| "The password change could not be applied to this saved host.".into())
    }
    pub fn save_editor_host(
        &self,
        original: Option<&EditableHost>,
        draft: &HostDraft,
        auth: HostAuthentication,
    ) -> Result<HostPasswordTarget, String> {
        self.write_host(original, draft, None, auth, None)
    }
    /// Save the host with its tags, notes, jump hosts and the settings it leaves to its Group.
    pub fn save_host_details(
        &self,
        original: Option<&EditableHost>,
        draft: &HostDraft,
        details: &HostDetails,
        auth: HostAuthentication,
    ) -> Result<HostPasswordTarget, String> {
        if let Some(problem) = host_problem(original.map(|host| host.id.as_str()), draft, details)
        {
            return Err(problem.into());
        }
        self.write_host(original, draft, Some(details), auth, None)
    }
    /// Save the host with its details and, in the same write, its route: `route` names the route the editor began from and the one to
    /// save, as the web interface's host editor sends it, or is `None` to leave the route as it is. Cloud routes supply the endpoint used for identity checks.
    pub fn save_host_with_route(
        &self,
        original: Option<&EditableHost>,
        draft: &HostDraft,
        details: &HostDetails,
        auth: HostAuthentication,
        route: Option<&crate::sync::transports::RouteChange>,
    ) -> Result<HostPasswordTarget, String> {
        let draft = draft.with_route_hostname(route.and_then(|change| change.kind.as_ref()));
        if let Some(problem) = host_problem(original.map(|host| host.id.as_str()), &draft, details)
        {
            return Err(problem.into());
        }
        self.write_host(original, &draft, Some(details), auth, route)
    }
    /// Create a host and its route in the selected Group's scope as one Records edit.
    pub fn create_editor_host(
        &self,
        draft: &HostDraft,
        details: &HostDetails,
        auth: HostAuthentication,
        route: Option<&crate::sync::transports::RouteChange>,
        group: Option<&HostGroupDestination>,
    ) -> Result<HostPasswordTarget, String> {
        let draft = draft.with_route_hostname(route.and_then(|change| change.kind.as_ref()));
        if let Some(problem) = host_problem(None, &draft, details) {
            return Err(problem.into());
        }
        self.write_host_from(None, None, &draft, Some(details), auth, route, group)
    }
    /// Save a new host that starts from `source`'s saved settings, in its scope and Group, as the web interface's Duplicate
    /// host does: the editor's fields and details replace the source's, and the copy trusts no server key yet. `route` is the route
    /// the copy is saved with, the source's as the editor copied it unless the person chose Address.
    pub fn duplicate_host(
        &self,
        source: &EditableHost,
        draft: &HostDraft,
        details: &HostDetails,
        auth: HostAuthentication,
        route: Option<crate::sync::transports::TransportKind>,
    ) -> Result<HostPasswordTarget, String> {
        let draft = draft.with_route_hostname(route.as_ref());
        if let Some(problem) = host_problem(None, &draft, details) {
            return Err(problem.into());
        }
        let change = route.map(|kind| crate::sync::transports::RouteChange {
            expected: None,
            kind: Some(kind),
        });
        self.write_host_from(None, Some(source), &draft, Some(details), auth, change.as_ref(), None)
    }
    /// Without `details` the saved tags, notes, jump hosts and inherited settings stay as they are.
    pub(super) fn write_host(
        &self,
        original: Option<&EditableHost>,
        draft: &HostDraft,
        details: Option<&HostDetails>,
        auth: HostAuthentication,
        route: Option<&crate::sync::transports::RouteChange>,
    ) -> Result<HostPasswordTarget, String> {
        self.write_host_from(original, None, draft, details, auth, route, None)
    }
    /// Saves `original`, or a new host that starts from `copy_of`'s saved settings, or a new host of its own.
    fn write_host_from(
        &self,
        original: Option<&EditableHost>,
        copy_of: Option<&EditableHost>,
        draft: &HostDraft,
        details: Option<&HostDetails>,
        auth: HostAuthentication,
        route: Option<&crate::sync::transports::RouteChange>,
        group: Option<&HostGroupDestination>,
    ) -> Result<HostPasswordTarget, String> {
        let id = match original {
            Some(host) => host.id.clone(),
            None => record_commands::new_host_id().map_err(|e| e.to_string())?,
        };
        self.with_edit_env(|env| {
            let verified = match &auth {
                HostAuthentication::Key(key) | HostAuthentication::RepairKey { replacement: key, .. } => {
                    Some(verified_key(env, key)?)
                }
                _ => None,
            };
            let review = RefCell::new(None);
            let generation = record_commands::apply_records(env, |state, now| {
                let mut scope = HostScope::Local;
                let mut payload = if let Some(host) = original {
                    let current =
                        repo::get_host(state, &id).map_err(|e| AppError::Other(e.to_string()))?;
                    if current.revision != host.revision {
                        return Err(AppError::Other(
                            "This host changed. Reopen its editor.".into(),
                        ));
                    }
                    current.host.payload
                } else if let Some(source) = copy_of {
                    let current = repo::get_host(state, &source.id)
                        .map_err(|e| AppError::Other(e.to_string()))?;
                    scope = current.host.scope;
                    HostPayload {
                        host_key: None,
                        ..current.host.payload
                    }
                } else {
                    serde_json::from_value::<HostPayload>(serde_json::json!({
                        "schema": HOST_SCHEMA, "alias": draft.alias, "hostname": draft.hostname,
                        "user": draft.user, "port": draft.port, "auth": AuthKind::Interactive
                    }))
                    .map_err(|_| AppError::Other("Invalid host fields.".into()))?
                };
                if let Some(target) = group {
                    let unavailable = || AppError::Other(
                        "The destination Group changed or is unavailable. Reopen the editor.".into(),
                    );
                    let shown = target.group();
                    let groups = record_groups::list_groups(state)
                        .map_err(|e| AppError::Other(e.to_string()))?;
                    let mut matches = groups.iter().filter(|entry| entry.group.id == shown.group.id);
                    if matches.next() != Some(shown) || matches.next().is_some() || shown.group_error.is_some() {
                        return Err(unavailable());
                    }
                    let ancestors = record_groups::ancestor_path(
                        state, &shown.group.scope, shown.group.payload.parent_id.as_deref(),
                    ).map_err(|_| unavailable())?;
                    if ancestors != target.ancestors {
                        return Err(unavailable());
                    }
                    scope = shown.group.scope.clone();
                    payload.group_id = Some(shown.group.id.clone());
                }
                if let Some(details) = details {
                    details.apply(&mut payload);
                }
                if (payload.inherit.contains(&InheritedField::Port) && draft.port != payload.port)
                    || (payload.inherit.contains(&InheritedField::User)
                        && draft.user != payload.user)
                {
                    return Err(AppError::Other(
                        "Edit inherited connection fields in the host group.".into(),
                    ));
                }
                if payload.inherit.contains(&InheritedField::Authentication)
                    && !matches!(auth, HostAuthentication::Keep | HostAuthentication::RepairKey { .. })
                {
                    return Err(AppError::Other(
                        "Authentication is set by the host group.".into(),
                    ));
                }
                match &auth {
                    HostAuthentication::Password | HostAuthentication::Interactive => {
                        payload.auth = if matches!(auth, HostAuthentication::Password) {
                            AuthKind::Password
                        } else {
                            AuthKind::Interactive
                        };
                        payload.key_id = None;
                    }
                    HostAuthentication::Key(_) => {
                        assign_key(state, &mut payload, verified.as_ref())?
                    }
                    HostAuthentication::RepairKey { expected, replacement } => {
                        key_repair::check_repair_write(
                            state, original, &payload, expected, replacement,
                        )?;
                        payload.inherit.retain(|field| *field != InheritedField::Authentication);
                        assign_key(state, &mut payload, verified.as_ref())?;
                    }
                    HostAuthentication::Keep => {}
                }
                payload.alias.clone_from(&draft.alias);
                payload.hostname.clone_from(&draft.hostname);
                payload.user.clone_from(&draft.user);
                payload.port = draft.port;
                let next = match original {
                    Some(host) => record_commands::update_host_with_route(
                        state,
                        &id,
                        &host.revision,
                        &payload,
                        false,
                        route,
                        now,
                    )?,
                    None if group.is_some() => record_commands::create_host_in_scope_with_route(
                        state, &id, scope, &payload, false, route, now,
                    )?,
                    None => record_commands::create_host_with_route(
                        state,
                        &id,
                        &scope,
                        &payload,
                        false,
                        route,
                        now,
                    )?,
                };
                let saved =
                    repo::get_host(&next, &id).map_err(|e| AppError::Other(e.to_string()))?;
                review.replace(Some((saved.revision, central_local::invocation(&next))));
                Ok(next)
            })?;
            env.events.status();
            env.events.wake_after_edit();
            let (revision, invocation) = review
                .into_inner()
                .expect("successful host edit supplied its revision");
            Ok(HostPasswordTarget {
                id: id.clone(),
                revision,
                generation,
                invocation: invocation.map(|scope| scope.with_generation(generation)),
            })
        })
        .map_err(|e| e.to_string())
    }
}

impl HostDraft {
    /// The address is also the endpoint used for saved SSH credentials and server identity.
    pub(crate) fn with_route_hostname(&self, route: Option<&crate::sync::transports::TransportKind>) -> Self {
        use crate::sync::transports::TransportKind;
        let mut draft = self.clone();
        match route {
            Some(TransportKind::AwsSsm { account_id, region, instance }) => {
                draft.hostname = crate::aws::hostname(account_id, region, instance);
            }
            Some(TransportKind::GcpIap { instance, .. })
                if draft.hostname.is_empty() || crate::sync::transports::is_ssm_hostname(&draft.hostname) =>
            {
                draft.hostname.clone_from(instance);
            }
            _ => {}
        }
        draft
    }
}
