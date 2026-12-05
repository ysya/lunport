//! Repair a saved host's SSH key without changing any other authentication settings.
use super::*;
use crate::session::{app::record_directory, directory::HostDirectory, protocol::HostQuery};
use std::{path::Path, sync::Arc};

pub struct KeyRepair {
    host: EditableHost,
    expected: KeySummary,
    jump_name: Option<String>,
    pub matching: Option<KeySummary>,
}

impl KeyRepair {
    pub fn host_name(&self) -> &str {
        &self.host.draft.alias
    }

    pub fn expected(&self) -> &KeySummary {
        &self.expected
    }

    pub fn inherits_authentication(&self) -> bool {
        self.host.inherits_auth
    }

    pub fn jump_name(&self) -> Option<&str> {
        self.jump_name.as_deref()
    }

    pub fn can_assign(&self) -> bool {
        self.jump_name.is_none()
            && (!self.host.inherits_auth || self.expected.authority == KeyAuthority::Local)
    }
}

pub struct RepairedHost(EditableHost);

const STALE: &str = "The host or its SSH key changed. Review the current connection settings.";

fn effective_key(host: &EditableHost) -> Option<&str> {
    if host.inherits_auth {
        host.inherited.as_ref()?.key_id.as_deref()
    } else {
        host.key_id
            .as_deref()
            .filter(|_| host.own_auth == AuthKind::Key)
    }
}

fn same_identity(expected: &KeySummary, candidate: &KeySummary) -> bool {
    crate::sync::records_v3::key_material_matches(
        &expected.expected,
        candidate.public_key(),
        &candidate.fingerprint,
    )
    .is_ok()
}

fn owner(host: &EditableHost) -> Option<Invocation> {
    host.invocation
        .clone()
        .map(|scope| scope.with_generation(0))
}

fn same_host(expected: &EditableHost, candidate: &EditableHost) -> bool {
    expected.id == candidate.id
        && owner(expected) == owner(candidate)
        && expected.revision == candidate.revision
        && expected.route == candidate.route
        && expected.inherited == candidate.inherited
}

pub(super) fn check_repair_write(
    state: &SyncStateV3,
    original: Option<&EditableHost>,
    payload: &HostPayload,
    expected: &KeySummary,
    replacement: &KeySummary,
) -> Result<(), AppError> {
    let stale = || AppError::Other(STALE.into());
    let original = original.ok_or_else(stale)?;
    central_local::check_invocation(state, owner(original).as_ref()).map_err(|_| stale())?;
    let current = repo::resolve_key(state, &expected.id).map_err(|_| stale())?;
    let host = repo::get_host(state, &original.id).map_err(|_| stale())?;
    let inherits_auth = payload.inherit.contains(&InheritedField::Authentication);
    if inherits_auth {
        if current.authority != repo::KeyAuthority::Local
            || details::inherited(state, &host.host) != original.inherited
        {
            return Err(stale());
        }
    }
    if inherits_auth != original.inherits_auth
        || host.group_error.is_some()
        || host.effective_payload.auth != AuthKind::Key
        || host.effective_payload.key_id.as_deref() != Some(expected.id.as_str())
        || crate::sync::transports::get(state, &original.id) != original.route
        || matches!(
            current.status,
            repo::KeyStatus::Conflict | repo::KeyStatus::Deleted
        )
        || current.public.as_ref() != Some(&expected.expected)
        || !same_identity(expected, replacement)
    {
        return Err(stale());
    }
    Ok(())
}

impl DesktopCore {
    pub fn review_key_repair(
        &self,
        host_id: &str,
        alias: &str,
        key_id: &str,
    ) -> Result<Option<KeyRepair>, String> {
        let snapshot = self.snapshot()?;
        if snapshot.account_locked {
            return Ok(None);
        }
        let Some(host) = snapshot.hosts.into_iter().find(|host| host.id == host_id) else {
            return Ok(None);
        };
        let jump_name = if host.draft.alias == alias && effective_key(&host) == Some(key_id) {
            None
        } else {
            let jump = self
                .with_env(|env| {
                    let (state, generation) = record_runtime::snapshot(env)?;
                    if generation != host.generation {
                        return Ok(None);
                    }
                    let Ok(route) = repo::resolve_host_chain(&state, host_id) else {
                        return Ok(None);
                    };
                    let mut hops = route.into_iter().filter(|hop| {
                        hop.host.id != host_id
                            && hop.effective_payload.alias == alias
                            && hop.effective_payload.auth == AuthKind::Key
                            && hop.effective_payload.key_id.as_deref() == Some(key_id)
                    });
                    let name = hops.next().map(|hop| hop.effective_payload.alias);
                    Ok(name.filter(|_| hops.next().is_none()))
                })
                .map_err(|error| error.to_string())?;
            let Some(jump) = jump else { return Ok(None) };
            Some(jump)
        };
        let Some(expected) = snapshot.keys.iter().find(|key| {
            key.id == key_id && key.status != KeyState::Conflict && same_identity(key, key)
        }) else {
            return Ok(None);
        };
        let matching = (jump_name.is_none()
            && (!host.inherits_auth || expected.authority == KeyAuthority::Local))
            .then(|| {
                snapshot.keys.iter().find(|key| {
                    key.id != expected.id
                        && key.available
                        && same_identity(expected, key)
                        && self.with_env(|env| verified_key(env, key)).is_ok()
                })
            })
            .flatten()
            .cloned();
        Ok(Some(KeyRepair {
            host,
            expected: expected.clone(),
            jump_name,
            matching,
        }))
    }

    /// An explicit assignment to this host uses the normal Records revision and key ownership checks.
    pub fn apply_key_repair(
        self: &Arc<Self>,
        repair: &KeyRepair,
        file: Option<&Path>,
    ) -> Result<RepairedHost, String> {
        let before = self.snapshot()?;
        let current = before
            .hosts
            .iter()
            .find(|host| same_host(&repair.host, host))
            .ok_or(STALE)?;
        if before.account_locked
            || !before
                .keys
                .iter()
                .any(|key| key.id == repair.expected.id && key.expected == repair.expected.expected)
        {
            return Err(STALE.into());
        }
        // Sync may have restored the expected key while the repair dialog was open.
        if self.repair_connection_ready(&current.id).is_ok() {
            return Ok(RepairedHost(current.clone()));
        }
        if let Some(jump) = repair.jump_name() {
            return Err(format!(
                "Restore the expected key for jump host {jump}, then check readiness again."
            ));
        }
        if !repair.can_assign() {
            return Err("This host takes its SSH key from its group. Restore that key through encrypted library sync or review the group's authentication.".into());
        }
        let selected = if let Some(path) = file {
            let imported = self
                .with_edit_env(|env| {
                    crate::sync::record_keys::import_matching_file(
                        env,
                        path,
                        before.key_destination.0.as_ref(),
                        &repair.expected.expected,
                    )
                })
                .map_err(|e| e.to_string())?;
            self.snapshot()?
                .keys
                .into_iter()
                .find(|key| key.id == imported.key_id)
                .ok_or("The matching key was imported. Refresh the library before assigning it.")?
        } else {
            repair
                .matching
                .clone()
                .ok_or("There is no matching key available on this device.")?
        };
        let selected_id = selected.id.clone();
        let target = self.write_host(
            Some(&repair.host),
            &repair.host.draft,
            None,
            HostAuthentication::RepairKey {
                expected: Arc::new(repair.expected.clone()),
                replacement: Arc::new(selected),
            },
            None,
        )?;
        let saved = self
            .snapshot()?
            .hosts
            .into_iter()
            .find(|host| target.is_for(host) && effective_key(host) == Some(selected_id.as_str()))
            .ok_or(STALE)?;
        self.repair_connection_ready(&saved.id)?;
        Ok(RepairedHost(saved))
    }

    /// Readiness uses the broker's own local route and key-material checks. No connection is started.
    fn repair_connection_ready(self: &Arc<Self>, host_id: &str) -> Result<(), String> {
        record_directory(self, self.terminal_services().gcp.clone())
            .resolve(&HostQuery::Id(host_id.to_owned()))
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn check_repaired_host(self: &Arc<Self>, repaired: &RepairedHost) -> Result<(), String> {
        let snapshot = self.snapshot()?;
        if snapshot.account_locked
            || !snapshot.hosts.iter().any(|host| {
                repaired.0.generation == host.generation && same_host(&repaired.0, host)
            })
        {
            return Err(STALE.into());
        }
        self.repair_connection_ready(&repaired.0.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{slot_rules::test_keys, testkit::MemKeychain};

    #[test]
    fn wrong_file_and_stale_host_cannot_change_the_saved_key() {
        use crate::vault::store::{Vault, vault_path};

        let root = tempfile::tempdir().unwrap();
        let core =
            crate::desktop_core::tests::open_fixture(root.path(), Arc::new(MemKeychain::default()))
                .unwrap();
        let destination = core.snapshot().unwrap().key_destination;
        core.import_key_text("frank", &test_keys::plain(), &destination)
            .unwrap();
        let original = core.snapshot().unwrap().keys.remove(0);
        let draft = HostDraft {
            alias: "web-1".into(),
            hostname: "web-1.example.com".into(),
            user: "frank".into(),
            port: 22,
        };
        core.create_host_with_key(&draft, Some(&original)).unwrap();
        let host = core.snapshot().unwrap().hosts.remove(0);
        core.with_env(|env| {
            let mut vault = Vault::open(&vault_path(&env.state_path), env.keychain, env.now())
                .expect("fixture vault");
            assert!(vault.remove(&original.id).unwrap());
            Ok(())
        })
        .unwrap();
        let review = || {
            core.review_key_repair(&host.id, &draft.alias, &original.id)
                .unwrap()
                .unwrap()
        };
        assert!(
            core.review_key_repair(&host.id, "other", &original.id)
                .unwrap()
                .is_none()
        );

        let wrong = root.path().join("wrong-key");
        std::fs::write(&wrong, test_keys::ecdsa()).unwrap();
        assert!(core.apply_key_repair(&review(), Some(&wrong)).is_err());
        assert_eq!(core.snapshot().unwrap().keys.len(), 1);
        assert_eq!(
            core.snapshot().unwrap().hosts[0].key_id.as_deref(),
            Some(original.id.as_str())
        );

        let matching = root.path().join("matching-key");
        std::fs::write(&matching, test_keys::plain()).unwrap();
        let repaired = core.apply_key_repair(&review(), Some(&matching)).unwrap();
        core.check_repaired_host(&repaired).unwrap();
        let saved = core.snapshot().unwrap().hosts.remove(0);
        assert_ne!(saved.key_id, host.key_id);
        assert_eq!(saved.draft, host.draft);
        core.delete_host(&saved).unwrap();
        assert!(core.check_repaired_host(&repaired).is_err());
        assert!(
            core.review_key_repair(&host.id, &draft.alias, &original.id)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn inherited_local_key_repair_changes_only_the_selected_hosts_authentication() {
        use crate::desktop_core::groups::{self, HostScope};
        use crate::sync::records_v3::GroupAuthentication;
        use crate::vault::store::{Vault, vault_path};

        let root = tempfile::tempdir().unwrap();
        let core =
            crate::desktop_core::tests::open_fixture(root.path(), Arc::new(MemKeychain::default()))
                .unwrap();
        let destination = core.snapshot().unwrap().key_destination;
        let private = test_keys::plain();
        core.import_key_text("expected", &private, &destination)
            .unwrap();
        let original = core.snapshot().unwrap().keys.remove(0);
        core.import_key_text("copy", &private, &destination)
            .unwrap();
        let mut group = groups::new_group();
        group.name = "Operations".into();
        group.defaults.port = Some(2200);
        group.defaults.authentication = Some(GroupAuthentication {
            auth: AuthKind::Key,
            key_id: Some(original.id.clone()),
        });
        core.save_group(None, &HostScope::Local, &group, true)
            .unwrap();
        let draft = HostDraft {
            alias: "web-1".into(),
            hostname: "web-1.example.com".into(),
            user: "frank".into(),
            port: 22,
        };
        core.create_host(&draft).unwrap();
        let snapshot = core.snapshot().unwrap();
        let staged = &snapshot.hosts[0];
        core.move_host_to_group(staged, Some(&snapshot.groups.entries[0]))
            .unwrap();
        let staged = core.snapshot().unwrap().hosts.remove(0);
        let mut details = staged.details.clone();
        details.inherit = vec![InheritedField::Port, InheritedField::Authentication];
        core.save_host_details(Some(&staged), &draft, &details, HostAuthentication::Keep)
            .unwrap();
        let host = core.snapshot().unwrap().hosts.remove(0);
        core.with_env(|env| {
            let mut vault = Vault::open(&vault_path(&env.state_path), env.keychain, env.now())
                .expect("fixture vault");
            assert!(vault.remove(&original.id).unwrap());
            Ok(())
        })
        .unwrap();

        let app = HostDraft {
            alias: "web-2".into(),
            ..draft.clone()
        };
        let jump_route = HostDetails {
            jump: vec![host.id.clone()],
            ..Default::default()
        };
        let app = core
            .save_host_details(None, &app, &jump_route, HostAuthentication::Keep)
            .unwrap();
        let via_jump = core
            .review_key_repair(app.host_id(), &draft.alias, &original.id)
            .unwrap()
            .unwrap();
        assert_eq!(via_jump.jump_name(), Some(draft.alias.as_str()));
        assert!(!via_jump.can_assign());
        assert!(core.apply_key_repair(&via_jump, None).is_err());

        let review = core
            .review_key_repair(&host.id, &draft.alias, &original.id)
            .unwrap()
            .unwrap();
        assert!(review.inherits_authentication());
        assert!(review.can_assign());
        let matching = review.matching.as_ref().unwrap().id.clone();
        let saved = core.apply_key_repair(&review, None).unwrap();
        core.check_repaired_host(&saved).unwrap();
        let snapshot = core.snapshot().unwrap();
        let host = snapshot
            .hosts
            .iter()
            .find(|host| host.draft.alias == draft.alias)
            .unwrap();
        assert_eq!(host.group_id, staged.group_id);
        assert!(host.inherits_port);
        assert_eq!(host.effective_port, 2200);
        assert!(!host.inherits_auth);
        assert_eq!(host.key_id.as_deref(), Some(matching.as_str()));
        assert_eq!(
            host.inherited.as_ref().unwrap().key_id.as_deref(),
            Some(original.id.as_str())
        );
    }
}
