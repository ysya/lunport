//! Foreground Records operations. Editor handles retain the exact revision shown.
mod connection_check;
mod credentials;
mod details;
mod key_management;
pub mod key_repair;
mod smoke;
mod ssh_actions;
use super::DesktopCore;
use crate::error::AppError;
use crate::sync::{
    central::payload::KeyStorage,
    record_commands::{self, edit_records},
    record_import::central_local::{self, Invocation},
    record_repository::{self as repo, RecordRevision},
    record_runtime,
    records_v3::{HostPayload, HostScope, KeySlotPayload, SyncStateV3, HOST_SCHEMA},
};
pub use crate::sync::records_v3::{AuthKind, InheritedField};
pub use connection_check::{ConnectionCheck, HostCheckTarget};
pub use credentials::{HostAuthentication, HostPasswordTarget, HostPasswordValue};
pub use details::{host_problem, tags_from_text, HostDetails, InheritedSettings};
pub use key_management::{KeyAlgorithm, KeyDeletion};
#[doc(hidden)]
pub use smoke::{isolated_hosts_smoke, isolated_mutable_hosts_smoke, isolated_preview};
pub use ssh_actions::{
    DeploymentPreview, DeploymentResult, HostOperation, Outcome as DeployOutcome,
    ReviewedDeployment,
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
    pub details: HostDetails,
    /// What the Group would supply for the settings this host can leave to it.
    pub inherited: Option<InheritedSettings>,
    pub route: Option<crate::sync::transports::HostTransport>,
    pub effective_address: String,
    pub effective_port: u16,
    pub effective_user: String,
    pub group_error: Option<String>,
    pub shared: bool,
    pub group_id: Option<String>,
    pin: Option<crate::sync::records_v3::StoredHostKey>,
    pub inherits_port: bool,
    pub inherits_user: bool,
    pub inherits_auth: bool,
    pub auth_label: String,
    /// The host's own authentication, which applies while it does not take the Group's.
    pub own_auth: AuthKind,
    pub key_id: Option<String>,
    pub password_auth: bool,
    pub ready: bool,
    /// What keeps the host from connecting, in the web interface's words: "Ready" when nothing does.
    pub readiness: &'static str,
    /// Why its saved route cannot be followed and which record to change, when that is what keeps it from connecting.
    pub problem: Option<String>,
    generation: u64,
    invocation: Option<Invocation>,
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
    /// Whether the key is this device's own or the account's, which syncs to the account's devices.
    pub authority: KeyAuthority,
    pub status: KeyState,
    /// Where an account's central server says the private key lives; `None` outside central sync.
    pub storage: Option<KeyHolder>,
    expected: KeySlotPayload,
    invocation: Option<Invocation>,
}

impl KeySummary {
    pub fn public_key(&self) -> &str {
        &self.expected.public_key
    }
}

/// Whose a saved key is: this device's library, or the account's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAuthority {
    Local,
    Account,
}

/// What the library says of a key's private half: here and matching, missing on this device, or not matching the account's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyState {
    Available,
    NeedsMaterial,
    Conflict,
}

/// Where a centrally managed key's private half lives: in the encrypted vault, on a hardware device or in an SSH agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyHolder {
    Managed,
    Hardware,
    ExternalAgent,
}

#[derive(Clone, Debug)]
pub struct KeyDestination(Option<Invocation>);

#[derive(Clone, Debug)]
pub struct DatabaseSummary {
    pub environment: crate::sync::databases::DatabaseEnvironment,
    pub id: String,
    pub supports_console: bool,
    pub name: String,
    pub target: String,
    pub route: String,
    pub kind: String,
}

#[derive(Clone, Debug)]
pub struct LibrarySnapshot {
    /// Whether the library is read-only here until this device's access to its account is restored.
    pub account_locked: bool,
    /// Whether the library is managed by an account's central server.
    pub central: bool,
    /// Whether changes to the account's shared records are paused, as during a migration or an update.
    pub shared_writes_blocked: bool,
    pub groups: super::groups::Groups,
    pub hosts: Vec<EditableHost>,
    pub keys: Vec<KeySummary>,
    pub key_destination: KeyDestination,
    pub databases: Vec<DatabaseSummary>,
}

fn auth_label(auth: AuthKind) -> &'static str {
    match auth {
        AuthKind::Key => "SSH key",
        AuthKind::Password => "Password",
        AuthKind::Interactive => "Keyboard-interactive",
    }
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

pub(super) fn group_host_defaults(
    path: &[crate::sync::records_v3::GroupRecord],
) -> Option<InheritedSettings> {
    let group = path.first()?;
    let payload = serde_json::from_value(serde_json::json!({
        "schema": crate::sync::records_v3::GROUPED_HOST_SCHEMA,
        "group_id": group.id,
        "alias": "preview",
        "hostname": "preview",
        "auth": AuthKind::Interactive,
    })).expect("group defaults preview is a valid host draft");
    let preview = crate::sync::records_v3::HostRecord {
        id: "0000000000000000".into(),
        scope: group.scope.clone(),
        payload,
    };
    details::inherited_for_path(&preview, path)
}

impl DesktopCore {
    pub fn snapshot(&self) -> Result<LibrarySnapshot, String> {
        self.with_env(|env| {
            let (state, generation) = record_runtime::snapshot(env)?;
            let records = repo::snapshot(&state).map_err(|e| AppError::Other(e.to_string()))?;
            let account_keys = env.runtime.core.lock().unwrap().account_keys.clone();
            let groups =
                super::groups::Groups::from_snapshot(&state, &records, account_keys.as_ref())?;
            let invocation =
                central_local::invocation(&state).map(|i| i.with_generation(generation));
            let mut routes: std::collections::HashMap<_, _> =
                crate::sync::transports::view(&state)
                    .into_iter()
                    .map(|route| (route.host_id.clone(), route))
                    .collect();
            let mut problems: std::collections::HashMap<_, _> = records
                .hosts
                .iter()
                .filter(|row| row.readiness == repo::HostReadiness::NeedsReview && row.group_error.is_none())
                .filter_map(|row| Some((row.host.id.clone(), repo::route_problem(&records, &row.host.id)?)))
                .collect();
            let hosts = records
                .hosts
                .into_iter()
                .map(|row| {
                    let inherited = details::inherited(&state, &row.host);
                    let payload = row.host.payload;
                    EditableHost {
                        details: HostDetails::of(&payload),
                        inherited,
                        route: routes.remove(&row.host.id),
                        problem: problems.remove(&row.host.id),
                        id: row.host.id,
                        ready: row.group_error.is_none()
                            && row.readiness == repo::HostReadiness::Ready,
                        readiness: match &row.readiness {
                            _ if row.group_error.is_some() => "Needs review",
                            repo::HostReadiness::Ready => "Ready",
                            repo::HostReadiness::NeedsKey(_) => "Needs key",
                            repo::HostReadiness::KeyConflict(_) => "Key conflict",
                            repo::HostReadiness::NeedsReview => "Needs review",
                        },
                        group_error: row.group_error,
                        password_auth: row.effective_payload.auth == AuthKind::Password,
                        generation,
                        invocation: invocation.clone(),
                        shared: !matches!(row.host.scope, HostScope::Local),
                        effective_port: row.effective_payload.port,
                        pin: payload.host_key,
                        group_id: payload.group_id,
                        inherits_auth: payload.inherit.contains(&InheritedField::Authentication),
                        auth_label: auth_label(payload.auth).into(),
                        own_auth: payload.auth,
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
                        effective_user: row.effective_payload.user,
                        revision: row.revision,
                    }
                })
                .collect();
            let ledger = state.local.central_projection.as_ref();
            // A deleted account key has no public half and is not listed, as the web interface leaves it out.
            let keys = records
                .keys
                .into_iter()
                .filter_map(|row| {
                    let key = row.public?;
                    let status = match row.status {
                        repo::KeyStatus::Available => KeyState::Available,
                        repo::KeyStatus::NeedsMaterial => KeyState::NeedsMaterial,
                        repo::KeyStatus::Conflict => KeyState::Conflict,
                        repo::KeyStatus::Deleted => return None,
                    };
                    Some(KeySummary {
                        storage: ledger.and_then(|ledger| ledger.key_storage(&row.id)).map(
                            |storage| match storage {
                                KeyStorage::Managed { .. } => KeyHolder::Managed,
                                KeyStorage::Hardware => KeyHolder::Hardware,
                                KeyStorage::ExternalAgent => KeyHolder::ExternalAgent,
                            },
                        ),
                        authority: match row.authority {
                            repo::KeyAuthority::Local => KeyAuthority::Local,
                            repo::KeyAuthority::Account => KeyAuthority::Account,
                        },
                        status,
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
                    environment: row.environment,
                })
                .collect();
            Ok(LibrarySnapshot {
                account_locked: crate::sync::central::controller::read_only(env)?,
                central: state
                    .local
                    .central
                    .as_ref()
                    .is_some_and(|owner| owner.control.cutover),
                shared_writes_blocked: crate::sync::records_v3::account_writes_blocked(&state),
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
        self.write_host(
            None,
            draft,
            None,
            HostAuthentication::from_key(selected),
            route,
        )
        .map(|_| ())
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
        self.write_host(
            Some(original),
            draft,
            None,
            HostAuthentication::from_key(selected),
            route,
        )
        .map(|_| ())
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
        self.generate_selected_key(name, destination, KeyAlgorithm::Ed25519, name, None)
    }
    pub fn generate_selected_key(
        &self,
        name: &str,
        destination: &KeyDestination,
        algorithm: KeyAlgorithm,
        comment: &str,
        passphrase: Option<HostPasswordValue>,
    ) -> Result<(), String> {
        self.with_edit_env(|env| {
            crate::sync::record_keys::generate_local_scoped(
                env,
                name,
                algorithm,
                comment,
                passphrase.map(HostPasswordValue::into_secret),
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

    /// Copies a pasted OpenSSH private key into the vault, with the same checks as a chosen file.
    pub fn import_key_text(
        &self,
        name: &str,
        private: &str,
        destination: &KeyDestination,
    ) -> Result<(), String> {
        let private = zeroize::Zeroizing::new(private.to_owned());
        self.with_edit_env(|env| {
            crate::sync::record_keys::import_local_scoped(
                env,
                name,
                private,
                crate::vault::store::EntryOrigin::Imported,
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

    #[test]
    fn pasted_private_keys_are_imported_as_local_keys_and_unreadable_text_saves_nothing() {
        use crate::sync::slot_rules::test_keys;
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let (owner, _) = DesktopCore::activate(
            engine::acquire_engine_lock(root).unwrap(),
            root.join("sync-state.json"),
            root.join(".ssh"),
            Some(root.into()),
            Arc::new(MemKeychain::default()),
        )
        .unwrap();
        let destination = owner.snapshot().unwrap().key_destination;
        let pasted = test_keys::armor(test_keys::PLAIN_BODY);
        owner
            .import_key_text("pasted", &pasted, &destination)
            .unwrap();
        let snapshot = owner.snapshot().unwrap();
        assert!(!snapshot.central && !snapshot.shared_writes_blocked);
        let [key] = snapshot.keys.as_slice() else {
            panic!("one key: {:?}", snapshot.keys)
        };
        assert_eq!(key.name, "pasted");
        assert_eq!(key.authority, KeyAuthority::Local);
        assert_eq!(key.status, KeyState::Available);
        assert!(key.available);
        assert_eq!(key.storage, None);
        let unreadable = format!("{}\nnot a key\n{}\n", test_keys::BEGIN, test_keys::END);
        for (name, text) in [
            ("other", unreadable.as_str()),
            ("other", key.public_key()),
            ("other.pub", pasted.as_str()),
        ] {
            assert!(owner.import_key_text(name, text, &destination).is_err(), "{name}");
        }
        assert_eq!(owner.snapshot().unwrap().keys.len(), 1);
    }
}

#[cfg(test)]
mod details_tests;
#[cfg(test)]
mod management_tests;
