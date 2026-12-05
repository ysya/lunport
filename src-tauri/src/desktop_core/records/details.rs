//! What the host editor saves beyond the address: tags, notes, jump hosts and the settings left to the Group.
use super::*;
use crate::sync::{
    record_groups,
    records_v3::{is_host_id, GroupRecord, HostRecord, GROUPED_HOST_SCHEMA, MAX_JUMPS},
};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostDetails {
    pub tags: Vec<String>,
    pub notes: String,
    /// The host's own jump hosts in order. They stay saved while the Group supplies the route.
    pub jump: Vec<String>,
    /// The settings this host leaves to its Group.
    pub inherit: Vec<InheritedField>,
}

impl HostDetails {
    pub(super) fn of(payload: &HostPayload) -> Self {
        Self {
            tags: payload.tags.clone(),
            notes: payload.notes.clone(),
            jump: payload.jump.clone(),
            inherit: payload.inherit.clone(),
        }
    }

    /// A host that belongs to a Group or leaves a setting to it is saved in the grouped format.
    pub(super) fn apply(&self, payload: &mut HostPayload) {
        payload.tags.clone_from(&self.tags);
        payload.notes.clone_from(&self.notes);
        payload.jump.clone_from(&self.jump);
        payload.inherit.clone_from(&self.inherit);
        payload.schema = if payload.group_id.is_some() || !payload.inherit.is_empty() {
            GROUPED_HOST_SCHEMA
        } else {
            HOST_SCHEMA
        };
    }
}

/// The tags of a comma-separated field, without the blanks between commas.
pub fn tags_from_text(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The first field that cannot be saved, as the editor words it. The repository validates the record again.
pub fn host_problem(
    id: Option<&str>,
    draft: &HostDraft,
    details: &HostDetails,
) -> Option<&'static str> {
    let spaced = |text: &str| text.chars().any(|c| c.is_whitespace() || c.is_control());
    if draft.alias.is_empty()
        || draft.alias.starts_with('-')
        || !draft
            .alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._@%-".contains(&b))
    {
        return Some("Enter a valid alias without spaces.");
    }
    if draft.hostname.is_empty() || spaced(&draft.hostname) {
        return Some("Enter a hostname or IP address without spaces.");
    }
    if draft.port == 0 {
        return Some("Port must be between 1 and 65535.");
    }
    if spaced(&draft.user) {
        return Some("Username cannot contain spaces or control characters.");
    }
    if details.jump.len() > MAX_JUMPS
        || details.jump.iter().collect::<BTreeSet<_>>().len() != details.jump.len()
        || details
            .jump
            .iter()
            .any(|jump| !is_host_id(jump) || Some(jump.as_str()) == id)
    {
        return Some("Choose up to five distinct jump hosts.");
    }
    None
}

/// What a host takes for each setting it can leave to its Group: the nearest Group that sets it, else the app default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InheritedSettings {
    pub user: String,
    pub port: u16,
    pub auth: AuthKind,
    pub auth_label: String,
    pub key_id: Option<String>,
    pub jump: Vec<String>,
    sources: Vec<(InheritedField, String)>,
}

impl InheritedSettings {
    /// Fields whose defaults are set by this Group or one of its ancestors.
    pub fn configured_fields(&self) -> Vec<InheritedField> {
        self.sources.iter().map(|(field, _)| *field).collect()
    }

    /// The name of the Group a setting comes from. The app default has no Group.
    pub fn source(&self, field: InheritedField) -> Option<&str> {
        self.sources
            .iter()
            .find(|(source, _)| *source == field)
            .map(|(_, name)| name.as_str())
    }
}

/// None when the Group chain cannot be resolved or its defaults do not make a valid host.
pub(super) fn inherited(
    state: &SyncStateV3,
    host: &HostRecord,
) -> Option<InheritedSettings> {
    let path = record_groups::ancestor_path(state, &host.scope, host.payload.group_id.as_deref()).ok()?;
    inherited_for_path(host, &path)
}

pub(super) fn inherited_for_path(
    host: &HostRecord,
    path: &[GroupRecord],
) -> Option<InheritedSettings> {
    let fields = [
        InheritedField::Port,
        InheritedField::User,
        InheritedField::Authentication,
        InheritedField::Jump,
        InheritedField::KeepaliveSecs,
        InheritedField::KeepaliveMaxMissed,
        InheritedField::ConnectTimeoutSecs,
    ];
    let mut preview = host.clone();
    preview.payload.schema = GROUPED_HOST_SCHEMA;
    preview.payload.inherit = fields.to_vec();
    let effective = record_groups::resolve_with_path(&preview, path).ok()?;
    let sources = fields
        .into_iter()
        .filter_map(|field| {
            let id = effective.inherited_from.get(field.as_str())?;
            let group = path.iter().find(|group| &group.id == id)?;
            Some((field, group.payload.name.clone()))
        })
        .collect();
    Some(InheritedSettings {
        user: effective.payload.user,
        port: effective.payload.port,
        auth: effective.payload.auth,
        auth_label: auth_label(effective.payload.auth).into(),
        key_id: effective.payload.key_id,
        jump: effective.payload.jump,
        sources,
    })
}
