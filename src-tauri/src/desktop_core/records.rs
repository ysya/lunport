//! Foreground Records operations. Editor handles retain the exact revision shown.
use super::DesktopCore;
use crate::error::AppError;
use crate::sync::{
    record_commands::{self, edit_records},
    record_import::central_local::{self, Invocation},
    record_repository::{self as repo, RecordRevision},
    record_runtime,
    records_v3::{
        AuthKind, HostPayload, HostScope, InheritedField, KeySlotPayload, SyncStateV3, HOST_SCHEMA,
    },
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostDraft {
    pub alias: String,
    pub hostname: String,
    pub user: String,
    pub port: u16,
}

#[derive(Clone, Debug)]
pub struct EditableHost {
    pub id: String,
    pub draft: HostDraft,
    pub effective_address: String,
    pub effective_port: u16,
    pub shared: bool,
    pub group_id: Option<String>,
    pin: Option<crate::sync::records_v3::StoredHostKey>,
    pub inherits_port: bool,
    pub inherits_user: bool,
    pub inherits_auth: bool,
    pub auth_label: String,
    pub key_id: Option<String>,
    pub(super) revision: RecordRevision,
}

impl EditableHost {
    pub fn fingerprint(&self) -> Option<(&str, &str)> {
        self.pin
            .as_ref()
            .map(|pin| (pin.algorithm.as_str(), pin.fingerprint.as_str()))
    }
}

#[derive(Clone, Debug)]
pub struct KeySummary {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
    pub available: bool,
    pub kind: String,
    expected: KeySlotPayload,
    invocation: Option<Invocation>,
}

impl KeySummary {
    pub fn public_key(&self) -> &str {
        &self.expected.public_key
    }
}

#[derive(Clone, Debug)]
pub struct KeyDestination(Option<Invocation>);

#[derive(Clone, Debug)]
pub struct DatabaseSummary {
    pub id: String,
    pub supports_console: bool,
    pub name: String,
    pub target: String,
    pub route: String,
    pub kind: String,
}

#[derive(Clone, Debug)]
pub struct LibrarySnapshot {
    pub account_locked: bool,
    pub groups: super::groups::Groups,
    pub hosts: Vec<EditableHost>,
    pub keys: Vec<KeySummary>,
    pub key_destination: KeyDestination,
    pub databases: Vec<DatabaseSummary>,
}

fn verified_key(
    env: &crate::sync::env::SyncEnv,
    selected: &KeySummary,
) -> Result<repo::KeyView, AppError> {
    let _vault = env.runtime.vault.lock().unwrap();
    let state = record_runtime::snapshot(env)?.0;
    let key =
        repo::resolve_key(&state, &selected.id).map_err(|e| AppError::Other(e.to_string()))?;
    let unavailable = || {
        AppError::Other("This SSH key changed or is unavailable. Reopen the host editor.".into())
    };
    let vault_id = key.vault_id.as_deref().ok_or_else(unavailable)?;
    if key.status != repo::KeyStatus::Available || key.public.as_ref() != Some(&selected.expected) {
        return Err(unavailable());
    }
    let vault = crate::vault::store::read_vault(
        &crate::vault::store::vault_path(&env.state_path),
        env.keychain,
    )
    .map_err(|_| AppError::Other("Unlock the SSH key vault before assigning a key.".into()))?;
    let entry = vault
        .get(vault_id)
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
    crate::session::record_material::verify(&key, &entry)
        .map_err(|message| AppError::Other(message.into()))?;
    Ok(key)
}

fn assign_key(
    state: &SyncStateV3,
    payload: &mut HostPayload,
    verified: Option<&repo::KeyView>,
) -> Result<(), AppError> {
    let Some(verified) = verified else {
        return Ok(());
    };
    if payload.inherit.contains(&InheritedField::Authentication) {
        return Err(AppError::Other(
            "Authentication is set by the host group.".into(),
        ));
    }
    let current =
        repo::resolve_key(state, &verified.id).map_err(|e| AppError::Other(e.to_string()))?;
    if &current != verified {
        return Err(AppError::Other(
            "This SSH key changed. Reopen the host editor.".into(),
        ));
    }
    payload.auth = AuthKind::Key;
    payload.key_id = Some(current.id);
    Ok(())
}

impl DesktopCore {
    pub fn snapshot(&self) -> Result<LibrarySnapshot, String> {
        self.with_env(|env| {
            let (state, generation) = record_runtime::snapshot(env)?;
            let records = repo::snapshot(&state).map_err(|e| AppError::Other(e.to_string()))?;
            let groups = super::groups::Groups::from_snapshot(&state, &records)?;
            let invocation =
                central_local::invocation(&state).map(|i| i.with_generation(generation));
            let hosts = records
                .hosts
                .into_iter()
                .map(|row| {
                    let payload = row.host.payload;
                    EditableHost {
                        id: row.host.id,
                        shared: !matches!(row.host.scope, HostScope::Local),
                        effective_port: row.effective_payload.port,
                        pin: payload.host_key,
                        group_id: payload.group_id,
                        inherits_auth: payload.inherit.contains(&InheritedField::Authentication),
                        auth_label: match payload.auth {
                            AuthKind::Key => "SSH key",
                            AuthKind::Password => "Password",
                            AuthKind::Interactive => "Keyboard-interactive",
                        }
                        .into(),
                        key_id: payload.key_id,
                        inherits_port: payload.inherit.contains(&InheritedField::Port),
                        inherits_user: payload.inherit.contains(&InheritedField::User),
                        draft: HostDraft {
                            alias: payload.alias,
                            hostname: payload.hostname,
                            user: payload.user,
                            port: payload.port,
                        },
                        effective_address: row.effective_payload.hostname,
                        revision: row.revision,
                    }
                })
                .collect();
            let keys = records
                .keys
                .into_iter()
                .filter_map(|row| {
                    let key = row.public?;
                    Some(KeySummary {
                        id: row.id,
                        name: key.name.clone(),
                        fingerprint: key.fingerprint.clone(),
                        kind: key.key_type.clone(),
                        available: row.status == repo::KeyStatus::Available
                            && row.vault_id.is_some(),
                        expected: key,
                        invocation: invocation.clone(),
                    })
                })
                .collect();
            let databases = crate::native_workspace::databases::summaries(&state)
                .map_err(AppError::Other)?
                .into_iter()
                .map(|row| DatabaseSummary {
                    id: row.id,
                    name: row.name,
                    target: row.target,
                    route: row.route,
                    kind: row.kind.into(),
                    supports_console: row.supports_console,
                })
                .collect();
            Ok(LibrarySnapshot {
                account_locked: Self::account_locked(env)?,
                hosts,
                groups,
                keys,
                key_destination: KeyDestination(invocation),
                databases,
            })
        })
        .map_err(|e| e.to_string())
    }

    pub fn create_host(&self, draft: &HostDraft) -> Result<(), String> {
        self.create_host_with_key(draft, None)
    }

    pub fn create_host_with_key(
        &self,
        draft: &HostDraft,
        selected: Option<&KeySummary>,
    ) -> Result<(), String> {
        self.create_host_and_route(draft, selected, None)
    }

    pub(super) fn create_host_and_route(
        &self,
        draft: &HostDraft,
        selected: Option<&KeySummary>,
        route: Option<&crate::sync::transports::RouteChange>,
    ) -> Result<(), String> {
        let payload: HostPayload = serde_json::from_value(serde_json::json!({
            "schema": HOST_SCHEMA, "alias": draft.alias, "hostname": draft.hostname,
            "user": draft.user, "port": draft.port, "auth": AuthKind::Interactive,
        }))
        .map_err(|e| e.to_string())?;
        let id = record_commands::new_host_id().map_err(|e| e.to_string())?;
        self.with_edit_env(|env| {
            let verified = selected.map(|key| verified_key(env, key)).transpose()?;
            edit_records(env, |state, now| {
                let mut payload = payload.clone();
                assign_key(state, &mut payload, verified.as_ref())?;
                record_commands::create_host_with_route(
                    state,
                    &id,
                    &HostScope::Local,
                    &payload,
                    false,
                    route,
                    now,
                )
            })
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    pub fn update_host(&self, original: &EditableHost, draft: &HostDraft) -> Result<(), String> {
        self.update_host_with_key(original, draft, None)
    }

    pub fn update_host_with_key(
        &self,
        original: &EditableHost,
        draft: &HostDraft,
        selected: Option<&KeySummary>,
    ) -> Result<(), String> {
        self.update_host_and_route(original, draft, selected, None)
    }

    pub(super) fn update_host_and_route(
        &self,
        original: &EditableHost,
        draft: &HostDraft,
        selected: Option<&KeySummary>,
        route: Option<&crate::sync::transports::RouteChange>,
    ) -> Result<(), String> {
        self.with_edit_env(|env| {
            let verified = selected.map(|key| verified_key(env, key)).transpose()?;
            edit_records(env, |state, now| {
                let current = repo::get_host(state, &original.id)
                    .map_err(|e| AppError::Other(e.to_string()))?;
                if current.revision != original.revision {
                    return Err(AppError::Other(
                        "This host changed. Reopen its editor to review the current settings."
                            .into(),
                    ));
                }
                let mut payload = current.host.payload;
                if (payload.inherit.contains(&InheritedField::Port) && draft.port != payload.port)
                    || (payload.inherit.contains(&InheritedField::User)
                        && draft.user != payload.user)
                {
                    return Err(AppError::Other(
                        "Edit inherited connection fields in the host group.".into(),
                    ));
                }
                assign_key(state, &mut payload, verified.as_ref())?;
                payload.alias.clone_from(&draft.alias);
                payload.hostname.clone_from(&draft.hostname);
                payload.user.clone_from(&draft.user);
                payload.port = draft.port;
                record_commands::update_host_with_route(
                    state,
                    &original.id,
                    &original.revision,
                    &payload,
                    false,
                    route,
                    now,
                )
            })
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    pub fn forget_host_identity(&self, host: &EditableHost) -> Result<(), String> {
        let pin = host
            .pin
            .as_ref()
            .ok_or("This host has no saved server identity.")?;
        let endpoint = repo::HostEndpoint {
            hostname: host.effective_address.clone(),
            port: host.effective_port,
        };
        self.with_edit_env(|env| {
            edit_records(env, |state, now| {
                repo::forget_host_key(state, &host.id, &host.revision, &endpoint, pin, now)
                    .map_err(|e| AppError::Other(e.to_string()))
            })
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    pub fn delete_host(&self, host: &EditableHost) -> Result<(), String> {
        self.with_edit_env(|env| {
            edit_records(env, |state, now| {
                record_commands::delete_host_with_route(state, &host.id, &host.revision, now)
            })
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    pub fn generate_key(&self, name: &str) -> Result<(), String> {
        let destination = self.snapshot()?.key_destination;
        self.generate_key_at(name, &destination)
    }

    pub fn generate_key_at(&self, name: &str, destination: &KeyDestination) -> Result<(), String> {
        self.with_edit_env(|env| {
            crate::sync::record_keys::generate_local_scoped(
                env,
                name,
                crate::vault::generate::KeyAlgorithm::Ed25519,
                name,
                None,
                destination.0.as_ref(),
            )?;
            Ok(())
        })
        .map_err(|e| e.to_string())
    }

    pub fn import_key_file(
        &self,
        name: &str,
        path: &std::path::Path,
        destination: &KeyDestination,
    ) -> Result<(), String> {
        self.with_edit_env(|env| {
            crate::sync::record_keys::import_local_file_scoped(
                env,
                name,
                path,
                destination.0.as_ref(),
            )?;
            Ok(())
        })
        .map_err(|e| e.to_string())
    }

    pub fn rename_key(&self, original: &KeySummary, name: &str) -> Result<(), String> {
        self.with_edit_env(|env| {
            if let Some(scope) = original.invocation.as_ref() {
                central_local::rename(env, scope, &original.id, &original.expected, name)
            } else {
                edit_records(env, |state, now| {
                    central_local::check_invocation(state, None)?;
                    repo::rename_key(state, &original.id, &original.expected, name, now)
                        .map_err(|e| AppError::Other(e.to_string()))
                })
            }
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{engine, testkit::MemKeychain};
    use std::sync::Arc;

    #[test]
    fn assigning_generated_keys_checks_live_authority_and_preserves_other_host_settings() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let credentials = Arc::new(MemKeychain::default());
        let open = || {
            DesktopCore::activate(
                engine::acquire_engine_lock(root).unwrap(),
                root.join("sync-state.json"),
                root.join(".ssh"),
                Some(root.into()),
                credentials.clone(),
            )
            .unwrap()
            .0
        };
        let owner = open();
        let draft = HostDraft {
            alias: "web-1".into(),
            hostname: "web-1.example.com".into(),
            port: 22,
            user: "frank".into(),
        };
        owner.generate_key("first").unwrap();
        let first = owner.snapshot().unwrap().keys.remove(0);
        owner.create_host_with_key(&draft, Some(&first)).unwrap();
        let host = owner.snapshot().unwrap().hosts.remove(0);
        assert_eq!(host.key_id.as_deref(), Some(first.id.as_str()));
        owner
            .with_env(|env| {
                edit_records(env, |state, now| {
                    let mut payload = repo::get_host(state, &host.id).unwrap().host.payload;
                    payload.notes = "Retained host notes".into();
                    payload.tags = vec!["test".into()];
                    payload.keepalive_secs = 84;
                    record_commands::update_host_with_route(
                        state,
                        &host.id,
                        &host.revision,
                        &payload,
                        false,
                        None,
                        now,
                    )
                })
            })
            .unwrap();
        owner.generate_key("second").unwrap();
        let snapshot = owner.snapshot().unwrap();
        let host = &snapshot.hosts[0];
        let second = snapshot.keys.iter().find(|k| k.name == "second").unwrap();
        owner.rename_key(second, "renamed").unwrap();
        assert!(owner
            .update_host_with_key(host, &draft, Some(second))
            .is_err());
        let second = owner
            .snapshot()
            .unwrap()
            .keys
            .into_iter()
            .find(|k| k.name == "renamed")
            .unwrap();
        owner
            .update_host_with_key(host, &draft, Some(&second))
            .unwrap();
        drop(owner);
        let owner = open();
        owner
            .with_env(|env| {
                let (state, _) = record_runtime::snapshot(env)?;
                let mut payload = repo::get_host(&state, &host.id).unwrap().host.payload;
                assert_eq!(payload.auth, AuthKind::Key);
                assert_eq!(payload.key_id.as_deref(), Some(second.id.as_str()));
                assert_eq!(payload.notes, "Retained host notes");
                assert_eq!(payload.tags, ["test"]);
                assert_eq!(payload.keepalive_secs, 84);
                payload.inherit.push(InheritedField::Authentication);
                let inherited = payload.clone();
                assert!(
                    assign_key(&state, &mut payload, Some(&verified_key(env, &first)?)).is_err()
                );
                assign_key(&state, &mut payload, None)?;
                assert_eq!(payload, inherited);
                Ok(())
            })
            .unwrap();
    }
}
