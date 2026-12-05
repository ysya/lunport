//! Group edits retain the scope, revision and deletion review shown in the native editor.
use super::DesktopCore;
pub use crate::sync::{
    record_groups::GroupView,
    records_v3::{AuthKind, GroupAuthentication, GroupDefaults, GroupPayload, HostScope},
};
use crate::{
    error::AppError,
    sync::{
        record_commands::{edit_records, new_host_id},
        record_groups, record_library, record_repository as repo,
        records_v3::{GroupRecord, SyncStateV3, GROUP_SCHEMA},
    },
};

mod order;
pub use order::GroupMove;

fn failed(e: repo::RepositoryError) -> AppError {
    AppError::Other(e.to_string())
}

/// The destination and its effective defaults as shown when a new host editor opens.
#[derive(Clone, Debug)]
pub struct HostGroupDestination {
    pub(super) group: GroupView,
    pub(super) ancestors: Vec<GroupRecord>,
    defaults: Option<super::InheritedSettings>,
}

impl HostGroupDestination {
    pub fn group(&self) -> &GroupView {
        &self.group
    }

    pub fn defaults(&self) -> Option<&super::InheritedSettings> {
        self.defaults.as_ref()
    }
}

#[derive(Clone, Debug)]
pub struct Groups {
    pub entries: Vec<GroupView>,
    pub creation_scope: Option<HostScope>,
    pub members: Vec<(String, String, String)>,
    /// Whether a new Group in `creation_scope` upgrades the saved format.
    pub creation_upgrades: bool,
    deletion_token: String,
    order: order::SavedOrder,
}

impl Groups {
    pub(super) fn from_snapshot(
        state: &SyncStateV3,
        rows: &repo::RepositorySnapshot,
        account_keys: Option<&crate::sync::crypto::ChainKeys>,
    ) -> Result<Self, AppError> {
        let creation_scope = record_library::creation_scope(state).ok();
        Ok(Self {
            order: order::SavedOrder::read(state, account_keys),
            entries: rows.groups.clone(),
            creation_upgrades: creation_scope
                .as_ref()
                .is_some_and(|scope| record_groups::upgrade_required(state, scope)),
            creation_scope,
            members: rows
                .hosts
                .iter()
                .filter_map(|h| {
                    Some((
                        h.host.id.clone(),
                        h.host.payload.alias.clone(),
                        h.host.payload.group_id.clone()?,
                    ))
                })
                .collect(),
            deletion_token: record_groups::deletion_snapshot_token(rows).map_err(failed)?,
        })
    }

    pub fn host_destination(&self, group: &GroupView) -> Option<HostGroupDestination> {
        let mut current = self.entries.iter().find(|entry| *entry == group)?;
        let mut path = Vec::new();
        loop {
            if current.group_error.is_some() || path.len() == 32 {
                return None;
            }
            path.push(current.group.clone());
            let Some(parent_id) = &current.group.payload.parent_id else {
                break;
            };
            current = self.entries.iter().find(|entry| {
                &entry.group.id == parent_id && entry.group.scope == group.group.scope
            })?;
        }
        let defaults = super::records::group_host_defaults(&path);
        Some(HostGroupDestination {
            group: group.clone(),
            ancestors: path.into_iter().skip(1).collect(),
            defaults,
        })
    }

    pub fn subtree_size(&self, root: &GroupView) -> (usize, usize) {
        let mut subtree = std::collections::HashSet::from([root.group.id.as_str()]);
        loop {
            let before = subtree.len();
            for g in &self.entries {
                if g.group.scope == root.group.scope
                    && g.group
                        .payload
                        .parent_id
                        .as_deref()
                        .is_some_and(|id| subtree.contains(id))
                {
                    subtree.insert(&g.group.id);
                }
            }
            if before == subtree.len() {
                break;
            }
        }
        let hosts = self
            .members
            .iter()
            .filter(|(_, _, group)| subtree.contains(group.as_str()))
            .count();
        (subtree.len(), hosts)
    }
}

pub fn new_group() -> GroupPayload {
    GroupPayload {
        schema: GROUP_SCHEMA,
        name: String::new(),
        parent_id: None,
        defaults: GroupDefaults::default(),
    }
}

impl DesktopCore {
    pub fn save_group(
        &self,
        original: Option<&GroupView>,
        scope: &HostScope,
        draft: &GroupPayload,
        allow_upgrade: bool,
    ) -> Result<(), String> {
        let id = match original {
            Some(g) => g.group.id.clone(),
            None => new_host_id().map_err(|e| e.to_string())?,
        };
        self.with_edit_env(|env| {
            edit_records(env, |s, now| match original {
                Some(g) => record_groups::update_group(s, &id, &g.revision, draft.clone(), now)
                    .map_err(failed),
                None => {
                    if &record_library::creation_scope(s).map_err(failed)? != scope {
                        return Err(AppError::Other(
                            "The library for new Groups changed. Reopen the editor.".into(),
                        ));
                    }
                    record_groups::create_group(
                        s,
                        &id,
                        scope.clone(),
                        draft.clone(),
                        allow_upgrade,
                        now,
                    )
                    .map_err(failed)
                }
            })
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    pub fn move_host_to_group(
        &self,
        host: &super::EditableHost,
        target: Option<&GroupView>,
    ) -> Result<(), String> {
        self.with_edit_env(|env| {
            edit_records(env, |state, now| {
                if let Some(target) = target {
                    let groups = record_groups::list_groups(state).map_err(failed)?;
                    if !groups
                        .iter()
                        .any(|group| group == target && group.group_error.is_none())
                    {
                        return Err(AppError::Other(
                            "The destination Group changed. Refresh the editor.".into(),
                        ));
                    }
                }
                record_library::set_host_group(
                    state,
                    &host.id,
                    &host.revision,
                    target.map(|g| g.group.id.as_str()),
                    now,
                )
                .map_err(failed)
            })
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    pub fn remove_group(&self, group: &GroupView, reviewed: &Groups) -> Result<(), String> {
        self.with_edit_env(|env| {
            edit_records(env, |s, now| {
                record_groups::delete_group(
                    s,
                    &group.group.id,
                    &group.revision,
                    Some(&reviewed.deletion_token),
                    now,
                )
                .map_err(failed)
            })
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::testkit::MemKeychain;
    #[test]
    fn a_new_group_asks_for_the_format_upgrade_only_while_the_library_needs_one() {
        let dir = tempfile::tempdir().unwrap();
        let owner = super::super::tests::open_fixture(
            dir.path(),
            std::sync::Arc::new(MemKeychain::default()),
        )
        .unwrap();
        let mut draft = new_group();
        draft.name = "Operations".into();
        let upgrades = owner.snapshot().unwrap().groups.creation_upgrades;
        assert_eq!(
            owner.save_group(None, &HostScope::Local, &draft, false).is_err(),
            upgrades
        );
        if upgrades {
            owner
                .save_group(None, &HostScope::Local, &draft, true)
                .unwrap();
        }
        assert!(!owner.snapshot().unwrap().groups.creation_upgrades);
        draft.name = "Development".into();
        owner
            .save_group(None, &HostScope::Local, &draft, false)
            .unwrap();
    }

    #[test]
    fn native_group_deletion_requires_the_reviewed_subtree_and_retains_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let owner = super::super::tests::open_fixture(
            dir.path(),
            std::sync::Arc::new(MemKeychain::default()),
        )
        .unwrap();
        let mut draft = new_group();
        draft.name = "Operations".into();
        owner
            .save_group(None, &HostScope::Local, &draft, true)
            .unwrap();
        let old = owner.snapshot().unwrap().groups;
        let group = &old.entries[0];
        draft.name = "Development".into();
        draft.parent_id = Some(group.group.id.clone());
        owner
            .save_group(None, &HostScope::Local, &draft, true)
            .unwrap();
        assert!(owner.remove_group(group, &old).is_err());
        let current = owner.snapshot().unwrap().groups;
        let host = crate::desktop_core::HostDraft {
            alias: "web-1".into(),
            hostname: "web-1".into(),
            user: "frank".into(),
            port: 22,
        };
        owner.create_host(&host).unwrap();
        let before = owner.snapshot().unwrap().hosts.remove(0);
        let child = current
            .entries
            .iter()
            .find(|g| g.group.payload.name == "Development")
            .unwrap();
        owner.move_host_to_group(&before, Some(child)).unwrap();
        assert!(owner.move_host_to_group(&before, None).is_err());
        let current = owner.snapshot().unwrap().groups;
        assert_eq!(current.subtree_size(group), (2, 1));
        owner.remove_group(group, &current).unwrap();
        let saved = owner.snapshot().unwrap();
        assert!(saved.groups.entries.is_empty());
        assert_eq!(saved.hosts[0].id, before.id);
        assert!(saved.hosts[0].group_id.is_none());
    }
}
