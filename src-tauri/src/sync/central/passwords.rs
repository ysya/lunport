//! Saved SSH passwords and databases' sign-in passwords use their own authenticated ciphertext rows, never public payloads.
//! No password material is Debug/Serialize or returned by a native command.
use super::{
    crypto::{self, DeviceKeys, VaultKeys},
    payload::{self, Data, Identity},
    wire::{invalid, RecordHeader},
};
use crate::{
    error::AppError,
    sync::{
        databases::{self, DatabaseKind, RdsTarget, SavedDatabase, ServerTarget, TlsMode},
        env::{Keychain, SyncEnv},
        record_import::central_local::{self, Context, Invocation},
        record_repository::{self as repo, HostView, RecordRevision},
        record_runtime,
        records_v3::{AuthKind, SyncStateV3},
    },
};
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

/// What an SSH password was saved for: the host's address and the user signed in as.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBinding {
    hostname: String,
    port: u16,
    user: String,
}
/// What a database's sign-in password was saved for: the server, the user, the route and the CA, and the TLS mode it was saved under.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseBinding {
    /// `postgres` or `mysql`.
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// The library host the database is reached through; written as `null` when it is reached directly.
    pub via_host: Option<String>,
    /// The lowercase hex SHA-256 of the record's `ca_pem` bytes; written as `null` when it has none.
    pub ca_sha256: Option<String>,
    pub tls: TlsMode,
    /// Changing the AWS account or Session Manager route invalidates a saved login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rds: Option<RdsTarget>,
}
impl DatabaseBinding {
    /// Only password-based PostgreSQL and MySQL servers have a login to save.
    pub(crate) fn of(db: &SavedDatabase) -> Option<DatabaseBinding> {
        let kind = match db.kind() {
            DatabaseKind::Postgres => "postgres",
            DatabaseKind::Mysql => "mysql",
            DatabaseKind::CloudSql | DatabaseKind::Sqlite => return None,
        };
        let ServerTarget { host, port, user, tls, ca_pem, rds, .. } = db.server.as_ref()?;
        if rds.as_ref().is_some_and(|rds| rds.iam) {
            return None;
        }
        Some(DatabaseBinding {
            kind: kind.into(),
            host: host.clone(),
            port: *port,
            user: user.clone(),
            via_host: db.via_host.clone(),
            ca_sha256: ca_pem.as_deref().map(|pem| crypto::hash(pem.as_bytes())),
            tls: *tls,
            rds: rds.clone(),
        })
    }
    /// Preserve existing keychain bindings byte for byte, and bind RDS logins to their AWS target as well.
    pub(crate) fn key(&self) -> String {
        let server = (&self.kind, &self.host, self.port, &self.user, &self.via_host, &self.ca_sha256);
        match &self.rds {
            Some(rds) => serde_json::to_string(&(server, rds)),
            None => serde_json::to_string(&server),
        }.unwrap_or_default()
    }
    fn valid(&self) -> bool {
        let text = |s: &str| !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control);
        matches!(self.kind.as_str(), "postgres" | "mysql")
            && text(&self.host)
            && self.port != 0
            && text(&self.user)
            && self.via_host.as_deref().is_none_or(|id| super::wire::hex(id, 16))
            && self.ca_sha256.as_deref().is_none_or(|digest| super::wire::hex(digest, 64))
            && self.rds.as_ref().is_none_or(|rds| {
                !rds.iam
                    && self.kind == "postgres"
                    && self.tls == TlsMode::VerifyFull
                    && self.ca_sha256.is_none()
                    && rds.validate(&self.host, self.via_host.as_deref()).is_ok()
            })
    }
}
/// A host's binding or a database's. Their fields differ, so a record holding one never parses as the other.
/// Only the binding is untagged: untagged deserialising buffers its input, and a password must stay outside that buffer.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Binding {
    Host(HostBinding),
    Database(DatabaseBinding),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Material {
    binding: Binding,
    // A secret random nonce also prevents public semantic hashes from being password verifiers.
    nonce: String,
    #[serde(deserialize_with = "secret")]
    value: Zeroizing<String>,
}
fn secret<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}
impl Material {
    pub fn validate(&self) -> Result<(), AppError> {
        if self.value.is_empty() || !super::wire::hex(&self.nonce, 32) {
            return Err(invalid());
        }
        match &self.binding {
            Binding::Host(binding) => {
                if self.value.len() > 16 * 1024
                    || binding.hostname.is_empty()
                    || binding.hostname.len() > 1024
                    || binding.hostname.chars().any(char::is_control)
                    || binding.port == 0
                    || binding.user.is_empty()
                    || binding.user.len() > 1024
                    || binding
                        .user
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(invalid());
                }
            }
            Binding::Database(binding) => {
                if self.value.len() > 1024 || self.value.chars().any(char::is_control) || !binding.valid() {
                    return Err(invalid());
                }
            }
        }
        Ok(())
    }
    pub(crate) fn binding(&self) -> &Binding {
        &self.binding
    }
    pub(super) fn outgoing(&self) -> impl Serialize + '_ {
        #[derive(Serialize)]
        struct Out<'a> {
            binding: &'a Binding,
            nonce: &'a str,
            value: &'a str,
        }
        Out {
            binding: &self.binding,
            nonce: &self.nonce,
            value: &self.value,
        }
    }
}
/// Whether two versions of a password record say the same: both a removal, or one password saved for one server. Each saving has a nonce
/// of its own, so their contents differ.
pub(super) fn same(one: &Data, other: &Data) -> bool {
    match (one, other) {
        (Data::Deleted, Data::Deleted) => true,
        (Data::Password(one), Data::Password(other)) => one.binding == other.binding && one.value == other.value,
        _ => false,
    }
}
fn binding(host: &HostView) -> Result<HostBinding, AppError> {
    if host.group_error.is_some() {
        return Err(invalid());
    }
    let p = &host.effective_payload;
    let user = if p.user.is_empty() {
        crate::session::os_identity::current_username().map_err(|_| invalid())?
    } else {
        p.user.clone()
    };
    Ok(HostBinding {
        hostname: p.hostname.clone(),
        port: p.port,
        user,
    })
}
fn identity(host: &HostView) -> Identity {
    Identity {
        kind: "password".into(),
        id: host.host.id.clone(),
        scope: Some(host.host.scope.clone()),
    }
}
fn local_slot(env: &SyncEnv, state: &SyncStateV3, host: &HostView) -> Result<String, AppError> {
    let root = env.state_path.to_str().ok_or_else(invalid)?;
    Ok(format!(
        "host-password:v1:{}",
        crypto::hash(
            &serde_json::to_vec(&(
                root,
                &state.device_id,
                &host.host.id,
                &host.host.scope,
                binding(host)?
            ))
            .map_err(|_| invalid())?
        )
    ))
}
fn open(
    state: &SyncStateV3,
    keys: &VaultKeys,
    envelope: &super::crypto::RecordEnvelope,
    hash: &str,
) -> Result<payload::Admitted, AppError> {
    let owner = state.local.central.as_ref().ok_or_else(invalid)?;
    let chain = owner.control.verified_chain()?;
    let h = &envelope.header;
    let author = chain
        .author_at(&h.membership_head, &h.author)
        .ok_or_else(invalid)?;
    let bytes = envelope.verify(&author.signing)?.open(keys)?;
    if crypto::hash(&bytes) != hash {
        return Err(invalid());
    }
    payload::admit(keys, h, &bytes)
}
/// One durable encrypted operation; a missing OS credential never requests deletion.
pub(super) fn enqueue(
    state: &SyncStateV3,
    keys: &VaultKeys,
    signer: &DeviceKeys,
    id: Identity,
    data: Data,
) -> Result<SyncStateV3, AppError> {
    let before = state.local.central.as_ref().ok_or_else(invalid)?;
    if !before.can_queue() || signer.public() != before.control.device.keys {
        return Err(invalid());
    }
    let anchor = before.control.anchor.as_ref().ok_or_else(invalid)?;
    let opaque = id.opaque(keys)?;
    let bytes = payload::encode(&id, &data)?;
    let mut next = state.clone();
    let owner = next.local.central.as_mut().ok_or_else(invalid)?;
    let chain = owner.control.verified_chain()?;
    let replica = owner.replica.as_mut().ok_or_else(invalid)?;
    let revision = replica.pending.get(&opaque).map_or(Ok(1), |p| {
        p.latest.local_revision.checked_add(1).ok_or_else(invalid)
    })?;
    let header = RecordHeader {
        origin: anchor.origin.clone(),
        account_id: anchor.account_id.clone(),
        genesis_hash: anchor.genesis_hash.clone(),
        vault_id: replica.vault.clone(),
        record_id: opaque,
        key_epoch: replica.checkpoint.epoch.to_string(),
        membership_head: chain.current().head().into(),
        author: owner.control.device.id.clone(),
        operation_id: "0".repeat(32),
        expected_revision: "0".into(),
        kind: "password".into(),
        deleted: matches!(data, Data::Deleted),
    };
    replica.enqueue(&chain, keys, signer, revision, header, &bytes)?;
    Ok(next)
}
/// Whether the library holds a password row under `id`, published or waiting to be, a removal included.
fn has_row(state: &SyncStateV3, keys: &VaultKeys, id: &Identity) -> Result<bool, AppError> {
    let opaque = id.opaque(keys)?;
    let replica = state
        .local
        .central
        .as_ref()
        .and_then(|o| o.replica.as_ref())
        .ok_or_else(invalid)?;
    Ok(replica.current.contains_key(&opaque) || replica.pending.contains_key(&opaque))
}
/// Adopt only bound local slots or legacy credentials for a locally approved exact identity.
/// Existing wire identities, including tombstones, permanently take precedence over legacy slots.
pub(super) fn adopt_saved(
    env: &SyncEnv,
    state: &SyncStateV3,
    keys: &VaultKeys,
    signer: &DeviceKeys,
) -> Result<SyncStateV3, AppError> {
    let mut next = state.clone();
    let mut captured = 0;
    for host in repo::snapshot(state).map_err(|_| invalid())?.hosts {
        if captured == 32 {
            break;
        }
        if host.effective_payload.auth != AuthKind::Password || host.group_error.is_some() {
            continue;
        }
        let id = identity(&host);
        if has_row(&next, keys, &id)? {
            continue;
        }
        let bound = binding(&host)?;
        let saved = env
            .keychain
            .get_noninteractive(&local_slot(env, state, &host)?)?;
        let saved = match saved {
            Some(value) => Some(value),
            None if state
                .local
                .credential_approvals
                .get(&host.host.id)
                .is_some_and(|approval| {
                    approval.hostname == bound.hostname
                        && approval.port == bound.port
                        && approval.user == bound.user
                        && approval.scope == host.host.scope
                        && state.local.central.as_ref().is_some_and(|o| {
                            approval.account_id.as_ref() == Some(&o.control.account_id)
                                && approval.relay_url.as_ref() == Some(&o.control.profile.origin)
                                && approval.device_id == o.control.device.id
                        })
                }) =>
            {
                env.keychain
                    .get_noninteractive(&crate::secrets::host_account(&host.host.id))?
            }
            None => None,
        };
        if let Some(value) = saved.filter(|s| !s.is_empty()) {
            let value=Zeroizing::new(value);
            let material = Material {
                binding: Binding::Host(bound),
                nonce: crypto::random_id(16)?,
                value,
            };
            next = enqueue(&next, keys, signer, id, Data::Password(material))?;
            captured += 1;
        }
    }
    Ok(next)
}
/// Uploads the keychain password of each library database that has no password record yet, a removal included, when the entry's
/// binding key equals the record's and its TLS mode is no stricter than the record's. At most 32 a round. Nothing while the Catalog this
/// device pulled is not settled (`projection_capture::catalog_settled`): its rows may still hold a database that Catalog deleted.
pub(super) fn adopt_saved_databases(
    env: &SyncEnv,
    state: &SyncStateV3,
    keys: &VaultKeys,
    signer: &DeviceKeys,
) -> Result<SyncStateV3, AppError> {
    if !super::projection_capture::catalog_settled(state, keys)? {
        return Ok(state.clone());
    }
    let mut next = state.clone();
    let mut captured = 0;
    // A database this device keeps for itself is not the library's: `view` answers the library's databases only while it syncs.
    for stored in databases::view(state) {
        if captured == 32 {
            break;
        }
        if !stored.synced || stored.blocked {
            continue;
        }
        let Some(binding) = DatabaseBinding::of(&stored.database) else {
            continue;
        };
        let id = database_identity(&stored.database.id);
        if has_row(&next, keys, &id)? {
            continue;
        }
        // Adopting is opportunistic: an entry that cannot be read without interaction now is tried again in a later round.
        let (key, tls, value) = match crate::session::database_secrets::keychain_login_noninteractive(env.keychain, &stored.database.id) {
            Ok(Some(entry)) => entry,
            Ok(None) => continue,
            Err(_) => {
                // Said once a run, without the keychain's error text.
                if !env.runtime.database_keychain_unreadable.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    eprintln!("[sync] saved database passwords could not be read from the keychain in the background; they stay on this device until a password is used or saved again");
                }
                continue;
            }
        };
        // A password saved to be sent over a stricter TLS mode than the record's is not uploaded for the record to send it with less.
        if key != binding.key() || tls > binding.tls {
            continue;
        }
        let material = Material {
            binding: Binding::Database(binding),
            nonce: crypto::random_id(16)?,
            value,
        };
        if material.validate().is_err() {
            continue;
        }
        next = enqueue(&next, keys, signer, id, Data::Password(material))?;
        captured += 1;
    }
    Ok(next)
}
/// The saved password of a host that outlives its deletion stays with it: deleting the host removed its password row, here or on the
/// other device, and the one this device last synced takes its place again.
pub(super) fn keep_with_host(state: &SyncStateV3, keys: &VaultKeys, signer: &DeviceKeys, host: &Identity) -> Result<SyncStateV3, AppError> {
    let id = Identity { kind: "password".into(), ..host.clone() };
    let opaque = id.opaque(keys)?;
    let ledger = state.local.central_projection.as_ref().ok_or_else(invalid)?;
    let Some(basis) = ledger.bases.get(&opaque).map(|basis| &basis.wire).filter(|basis| !basis.version.envelope.header.deleted) else {
        return Ok(state.clone());
    };
    let saved = open(state, keys, &basis.version.envelope, &basis.content_hash)?.data;
    let mut next = state.clone();
    let replica = next.local.central.as_mut().and_then(|owner| owner.replica.as_mut()).ok_or_else(invalid)?;
    if replica.conflicts.contains_key(&opaque) {
        return Ok(next);
    }
    if let Some(pending) = replica.pending.get(&opaque) {
        // A password saved since stays, and a removal already sent is the server's to answer.
        if !pending.latest.envelope.header.deleted || pending.sent.is_some() {
            return Ok(next);
        }
        replica.pending.remove(&opaque);
    }
    if replica.current.get(&opaque).is_some_and(|current| current.version.envelope.header.deleted) {
        return enqueue(&next, keys, signer, id, saved);
    }
    Ok(next)
}
/// Reconcile a password edit once the projected Catalog confirms its database was removed.
fn retire_deleted_database_edit(replica: &mut super::replica::Replica, opaque: &str) {
    let conflicted = replica.conflicts.remove(opaque).is_some();
    let Some(pending) = replica.pending.get(opaque) else { return };
    let current = replica.current.get(opaque);
    let revision = current.map_or("0", |base| base.version.revision.as_str());
    // Preserve receipts and retryable operations. An older expected revision can no longer commit.
    if pending.claimed.is_some()
        || pending.sent.as_ref().is_some_and(|sent| sent.envelope.header.expected_revision == revision)
    {
        return;
    }
    if conflicted || pending.latest.envelope.header.expected_revision != revision
        || current.is_some_and(|base| base.version.envelope.header.deleted)
    {
        replica.pending.remove(opaque);
    }
}

/// A deleted host or database also removes its secret. Endpoint edits retain ciphertext but cannot use it.
pub(super) fn capture_removed(
    state: &SyncStateV3,
    keys: &VaultKeys,
    signer: &DeviceKeys,
) -> Result<SyncStateV3, AppError> {
    capture_removed_settled(state, keys, signer).map(|(next, _)| next)
}
/// `capture_removed`, with the ids of the databases whose password row is settled in `state`: published, a removal included, with no
/// change of this device waiting and no conflict (`empty_keychain_copies`).
pub(super) fn capture_removed_settled(
    state: &SyncStateV3,
    keys: &VaultKeys,
    signer: &DeviceKeys,
) -> Result<(SyncStateV3, Vec<String>), AppError> {
    let owner = state.local.central.as_ref().ok_or_else(invalid)?;
    let replica = owner.replica.as_ref().ok_or_else(invalid)?;
    let mut rows = std::collections::BTreeMap::new();
    for (opaque, base) in &replica.current {
        if base.version.envelope.header.kind == "password" {
            rows.insert(
                opaque.clone(),
                open(state, keys, &base.version.envelope, &base.content_hash)?,
            );
        }
    }
    for (opaque, pending) in &replica.pending {
        if pending.latest.envelope.header.kind == "password" {
            rows.insert(
                opaque.clone(),
                open(
                    state,
                    keys,
                    &pending.latest.envelope,
                    &pending.latest.content_hash,
                )?,
            );
        }
    }
    let settled = rows
        .iter()
        .filter(|(opaque, row)| {
            row.identity.scope.is_none()
                && replica.current.contains_key(*opaque)
                && !replica.pending.contains_key(*opaque)
                && !replica.conflicts.contains_key(*opaque)
        })
        .map(|(_, row)| row.identity.id.clone())
        .collect();
    let mut next = state.clone();
    for (opaque, row) in rows {
        if row.identity.scope.is_none() {
            if !databases::deleted_in_library(state, &row.identity.id) {
                continue;
            }
            let editing = replica.pending.contains_key(&opaque) || replica.conflicts.contains_key(&opaque);
            if !editing && matches!(row.data, Data::Deleted) {
                continue;
            }
            if editing {
                let ledger = state.local.central_projection.as_ref().ok_or_else(invalid)?;
                if !ledger.catalog.databases.iter().any(|db| db.id == row.identity.id)
                    && super::projection_capture::catalog_settled(state, keys)?
                {
                    let replica = next.local.central.as_mut().and_then(|o| o.replica.as_mut()).ok_or_else(invalid)?;
                    retire_deleted_database_edit(replica, &opaque);
                }
            }
            next = enqueue(&next, keys, signer, row.identity, Data::Deleted)?;
            continue;
        }
        if matches!(row.data, Data::Deleted) {
            continue;
        }
        let live = match repo::get_host(state, &row.identity.id) {
            Ok(host) => Some(host.host.scope) == row.identity.scope,
            Err(repo::RepositoryError::Validation(
                crate::sync::records_v3::RecordValidationError::HostNotFound(_),
            )) => false,
            Err(_) => return Err(invalid()),
        };
        // A host another device kept, or added with its password, reaches this device's rows at the end of the round that read it.
        let host = Identity { kind: "host".into(), ..row.identity.clone() }.opaque(keys)?;
        let arriving = !replica.pending.contains_key(&host)
            && replica.current.get(&host).is_some_and(|base| !base.version.envelope.header.deleted);
        if !live && !arriving {
            next = enqueue(&next, keys, signer, row.identity, Data::Deleted)?;
        }
    }
    Ok((next, settled))
}
/// Empties this device's keychain entry of each database in `settled` (`capture_removed_settled`) when it holds something, without
/// interaction: once the library holds a database's password, or its removal, as the other devices have it, an older copy here must not
/// become its password again. At most once per database in a run of the app (`done`). A keychain that cannot be read or written is left
/// as it is and the database counts as done all the same; using the database's password empties it later (`LibraryLogins::clean_up`).
pub(super) fn empty_keychain_copies(keychain: &dyn Keychain, done: &std::sync::Mutex<std::collections::BTreeSet<String>>, settled: &[String]) {
    for id in settled {
        if !done.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(id.clone()) {
            continue;
        }
        let account = crate::session::database_secrets::login_account(id);
        let held = keychain.get_noninteractive(&account).ok().flatten().map(Zeroizing::new);
        if held.is_some_and(|text| !text.is_empty()) {
            let _ = keychain.set_noninteractive(&account, "");
        }
    }
}
/// Native editor mutation. The submitted password is never an ordinary record DTO.
pub(crate) fn change(
    env: &SyncEnv,
    id: &str,
    expected: &RecordRevision,
    generation: u64,
    invocation: Option<&Invocation>,
    value: Option<&str>,
) -> Result<(), AppError> {
    let _life = env.runtime.lifecycle.lock().unwrap();
    let _publication = env.runtime.format_publication.lock().unwrap();
    record_runtime::writes_allowed(&env.runtime.core.lock().unwrap())?;
    let (state, current_generation) = record_runtime::snapshot(env)?;
    if current_generation != generation {
        return Err(crate::sync::runtime::superseded());
    }
    central_local::check_request(&state, current_generation, invocation)?;
    let host = repo::get_host(&state, id).map_err(|_| invalid())?;
    if &host.revision != expected {
        return Err(crate::sync::runtime::superseded());
    }
    if let Some(value) = value {
        Material {
            binding: Binding::Host(binding(&host)?),
            nonce: "0".repeat(32),
            value: Zeroizing::new(value.into()),
        }
        .validate()?;
    }
    if state
        .local
        .central
        .as_ref()
        .is_some_and(|o| o.control.cutover)
    {
        let data = match value {
            Some(value) => Data::Password(Material {
                binding: Binding::Host(binding(&host)?),
                nonce: crypto::random_id(16)?,
                value: Zeroizing::new(value.into()),
            }),
            None => Data::Deleted,
        };
        publish(env, &state, generation, identity(&host), |_| Ok(Some(data)))?;
    } else {
        let slot = local_slot(env, &state, &host)?;
        match value {
            Some(value) => env.keychain.set(&slot, value)?,
            // An empty bound slot is a local tombstone. Removing it would fall back to an
            // unbound legacy credential, possibly owned by a different retained workspace.
            None => env.keychain.set(&slot, "")?,
        }
        if record_runtime::snapshot(env)? != (state, current_generation) {
            return Err(crate::sync::runtime::superseded());
        }
    }
    drop(_publication);
    drop(_life);
    env.events.status();
    env.events.wake_after_edit();
    Ok(())
}
/// Signing out of the account puts the passwords the library holds out of reach on this device, even those saved since: they can
/// be replaced or removed, not used. Being offline does not.
fn require_account(state: &SyncStateV3) -> Result<(), AppError> {
    if !state.local.central.as_ref().is_some_and(|owner| owner.can_upload()) {
        return Err(AppError::Other("Sign in to this library's account to use its saved passwords.".into()));
    }
    Ok(())
}
/// Read only after the broker's locally confirmed host-key decision. Every value remains native.
pub(crate) fn read(env: &SyncEnv, id: &str) -> Result<Option<Zeroizing<String>>, AppError> {
    let _life = env.runtime.lifecycle.lock().unwrap();
    let (state, generation) = record_runtime::snapshot(env)?;
    let host = repo::get_host(&state, id).map_err(|_| invalid())?;
    if !state.local.central.as_ref().is_some_and(|o| o.control.cutover) {
        let value = match env.keychain.get(&local_slot(env, &state, &host)?)? {
            Some(value) => Some(value),
            None => env.keychain.get(&crate::secrets::host_account(id))?,
        };
        return Ok(value.filter(|s| !s.is_empty()).map(Zeroizing::new));
    }
    require_account(&state)?;
    let context = Context::load(env, &state)?;
    let value = match latest(&state, context.keys(), &identity(&host))? {
        Latest::Conflict => return Ok(None),
        Latest::Row { row, .. } => match row.data {
            Data::Password(material) if material.binding == Binding::Host(binding(&host)?) => {
                Some(material.value)
            }
            _ => None,
        },
        Latest::Absent => env
            .keychain
            .get(&local_slot(env, &state, &host)?)?
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new),
    };
    confirm(env, &context, state, generation)?;
    Ok(value)
}
/// The latest record the library holds under `expected`: this device's pending change, else the published record.
enum Latest {
    Absent,
    Conflict,
    /// `settled`: the published record, with no change of this device waiting to be.
    Row { row: payload::Admitted, settled: bool },
}
fn latest(state: &SyncStateV3, keys: &VaultKeys, expected: &Identity) -> Result<Latest, AppError> {
    let opaque = expected.opaque(keys)?;
    let owner = state.local.central.as_ref().ok_or_else(invalid)?;
    let replica = owner.replica.as_ref().ok_or_else(invalid)?;
    if replica.conflicts.contains_key(&opaque) {
        return Ok(Latest::Conflict);
    }
    let (row, settled) = if let Some(pending) = replica.pending.get(&opaque) {
        (open(state, keys, &pending.latest.envelope, &pending.latest.content_hash)?, false)
    } else if let Some(base) = replica.current.get(&opaque) {
        (open(state, keys, &base.version.envelope, &base.content_hash)?, true)
    } else {
        return Ok(Latest::Absent);
    };
    if row.identity != *expected {
        return Err(invalid());
    }
    Ok(Latest::Row { row, settled })
}
/// What was read from `state` stands only while the library and the runtime still hold `state` at `generation`.
fn confirm(env: &SyncEnv, context: &Context, state: SyncStateV3, generation: u64) -> Result<(), AppError> {
    context.verify(env, &state)?;
    if record_runtime::snapshot(env)? != (state, generation) {
        return Err(crate::sync::runtime::superseded());
    }
    Ok(())
}
/// Writes the operation `data` chooses for `id` (`None`: nothing to write) to the library, as of `state` at `generation`.
/// The caller holds the lifecycle and publication locks.
fn publish(
    env: &SyncEnv,
    state: &SyncStateV3,
    generation: u64,
    id: Identity,
    data: impl FnOnce(&Context) -> Result<Option<Data>, AppError>,
) -> Result<(), AppError> {
    let context = Context::load(env, state)?;
    let Some(data) = data(&context)? else {
        return Ok(());
    };
    let candidate = enqueue(state, context.keys(), context.signer(), id, data)?;
    context.verify(env, state)?;
    record_runtime::commit_candidate(env, generation, candidate)?;
    Ok(())
}
/// A database's password record: named by the database's id, without a host's scope.
fn database_identity(id: &str) -> Identity {
    Identity {
        kind: "password".into(),
        id: id.into(),
        scope: None,
    }
}
/// What the library holds as the saved sign-in password of a database. No `Debug`.
pub(crate) enum DatabaseLogin {
    /// The library never held one.
    Absent,
    /// A record says it was removed.
    Removed,
    /// Two devices changed it; neither is used until the person chooses.
    Conflict,
    /// `settled`: the record is published and no change of this device waits to be.
    Saved { binding: DatabaseBinding, nonce: String, value: Zeroizing<String>, settled: bool },
}
/// Reads the password the library holds for the database `id`, which the library must hold (`databases::library_database`).
/// Fails when the library cannot be opened (locked, signed out). The binding is returned as recorded, for the caller to compare.
pub(crate) fn read_database(env: &SyncEnv, id: &str) -> Result<DatabaseLogin, AppError> {
    let _life = env.runtime.lifecycle.lock().unwrap();
    let (state, generation) = record_runtime::snapshot(env)?;
    databases::library_database(&state, id).ok_or_else(invalid)?;
    require_account(&state)?;
    let context = Context::load(env, &state)?;
    let login = match latest(&state, context.keys(), &database_identity(id))? {
        Latest::Absent => DatabaseLogin::Absent,
        Latest::Conflict => DatabaseLogin::Conflict,
        Latest::Row { row, settled } => match row.data {
            Data::Deleted => DatabaseLogin::Removed,
            Data::Password(Material {
                binding: Binding::Database(binding),
                nonce,
                value,
            }) => DatabaseLogin::Saved {
                binding,
                nonce,
                value,
                settled,
            },
            _ => return Err(invalid()),
        },
    };
    confirm(env, &context, state, generation)?;
    Ok(login)
}
/// Saves (`Some`) or removes (`None`) the password the library holds for the database `id`. A save must name the settings the
/// library's record of the database has (`DatabaseBinding::of`), else it is superseded, as is a save for a database the library does
/// not hold; removing the password of such a database changes nothing, and so does removing one already removed.
pub(crate) fn change_database(
    env: &SyncEnv,
    id: &str,
    value: Option<(&DatabaseBinding, &str)>,
) -> Result<(), AppError> {
    let _life = env.runtime.lifecycle.lock().unwrap();
    let _publication = env.runtime.format_publication.lock().unwrap();
    record_runtime::writes_allowed(&env.runtime.core.lock().unwrap())?;
    let (state, generation) = record_runtime::snapshot(env)?;
    let Some(database) = databases::library_database(&state, id) else {
        return match value {
            Some(_) => Err(crate::sync::runtime::superseded()),
            None => Ok(()),
        };
    };
    let expected = database_identity(id);
    let data = match value {
        Some((binding, value)) => {
            if DatabaseBinding::of(&database).as_ref() != Some(binding) {
                return Err(crate::sync::runtime::superseded());
            }
            let material = Material {
                binding: Binding::Database(binding.clone()),
                nonce: crypto::random_id(16)?,
                value: Zeroizing::new(value.into()),
            };
            material.validate()?;
            Some(Data::Password(material))
        }
        None => None,
    };
    publish(env, &state, generation, expected.clone(), |context| {
        Ok(match data {
            Some(data) => Some(data),
            None => match latest(&state, context.keys(), &expected)? {
                Latest::Row { row, .. } if matches!(row.data, Data::Deleted) => None,
                _ => Some(Data::Deleted),
            },
        })
    })?;
    drop(_publication);
    drop(_life);
    env.events.status();
    env.events.wake_after_edit();
    Ok(())
}


#[cfg(test)]
#[path = "password_tests.rs"]
mod tests;
