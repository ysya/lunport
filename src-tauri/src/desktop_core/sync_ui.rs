//! Foreground sync actions for the library owned by this native window.
use super::DesktopCore;
use crate::{
    error::AppError,
    sync::{
        central::{self, account_access, automatic, browser_account, controller, devices},
        env::SyncEnv,
    },
};
use std::sync::Arc;
use zeroize::Zeroizing;

pub use central::{
    account_access::{Registry as AccountDevices, Selection as AccountSelection},
    authentication::Method as LoginMethod,
    conflicts::{Choice as ConflictChoice, View as Conflict},
    controller::Status,
    devices::Registry as MembershipDevices,
    notices::Shown as SyncNotice,
    migration_flow::Preparation as MigrationReview,
};

/// An observed account and encryption membership. Status notifications can also be delivered
/// for new pending writes and cooldowns, which do not invalidate a device selection.
pub fn same_scope(a: &Status, b: &Status) -> bool {
    a.service == b.service
        && a.account_id == b.account_id
        && a.device_id == b.device_id
        && a.root_fingerprint == b.root_fingerprint
        && a.membership_head == b.membership_head
        && a.authorization_epoch == b.authorization_epoch
        && a.phase == b.phase
        && a.automatic_phase == b.automatic_phase
        && a.has_session == b.has_session
        && a.account_authenticated == b.account_authenticated
}

pub struct BrowserOperation {
    core: Arc<DesktopCore>,
    id: String,
}
impl BrowserOperation {
    pub fn cancel(&self) {
        if browser_account::cancel(&self.core.runtime, Some(&self.id)) {
            crate::sync::env::SyncEvents::status(self.core.as_ref());
        }
    }
}
impl Drop for BrowserOperation {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[derive(Clone)]
pub struct MembershipSelection {
    pub device: String,
    pub fingerprint: String,
    pub membership_head: String,
    pub authorization_epoch: String,
}

pub enum SyncAction {
    Discover(String),
    SignIn {
        service: String,
        method: Option<LoginMethod>,
        operation: Arc<BrowserOperation>,
    },
    Password(Zeroizing<String>),
    EnableAutomatic,
    SyncNow,
    Conflicts,
    ResolveConflict {
        id: String,
        token: String,
        choice: ConflictChoice,
        alias: Option<String>,
    },
    MigrationStatus,
    PrepareMigration,
    ConfirmMigration(String),
    ContinueMigration,
    RefreshAccount,
    SignOut,
    AccountDevices,
    MembershipDevices,
    RevokeAccount(AccountSelection, Arc<BrowserOperation>),
    RevokeMembership(MembershipSelection),
}

impl SyncAction {
    pub fn password(value: String) -> Self {
        Self::Password(Zeroizing::new(value))
    }
}

pub enum SyncResult {
    Notice(&'static str),
    Methods {
        service: String,
        passkey: bool,
        oidc: bool,
    },
    Conflicts(Vec<Conflict>),
    Migration(MigrationReview),
    Account(AccountDevices),
    Membership(MembershipDevices),
}

fn open_browser(url: String) -> Result<(), AppError> {
    open::that_detached(url)
        .map_err(|_| AppError::Other("Could not open the system browser for sign-in.".into()))
}

fn revoke_notice(result: devices::RevokeResult) -> SyncResult {
    SyncResult::Notice(if !result.access_revoked || result.barrier_pending {
        "Revocation is pending. Refresh the device list and retry to finish blocking cloud access."
    } else if result.rekey_pending {
        "Cloud access revoked. Encryption key rotation is pending."
    } else {
        "Cloud access revoked."
    })
}

impl DesktopCore {
    pub fn sync_status(&self) -> Result<Status, String> {
        self.with_env(controller::status).map_err(|e| e.to_string())
    }

    /// Whether this library is linked to a sync account, for a page that polls it.
    pub fn sync_linked(&self) -> bool {
        controller::linked(&self.env(self.credentials.as_ref()))
    }

    /// Puts away the notices with these ids (`Status::notices`): the person has read them.
    pub fn dismiss_sync_notices(&self, ids: &[String]) -> Result<(), String> {
        self.with_env(|env| central::notices::dismiss(env, ids)).map_err(|e| e.to_string())?;
        crate::sync::env::SyncEvents::status(self);
        Ok(())
    }

    /// Cancels the browser sign-in waiting for this library, whichever page started it, as the web interface's Cancel sign-in
    /// does.
    pub fn cancel_sign_in(&self) -> Result<(), String> {
        controller::require_enabled().map_err(|e| e.to_string())?;
        if browser_account::cancel(&self.runtime, None) {
            crate::sync::env::SyncEvents::status(self);
        }
        Ok(())
    }

    pub fn begin_browser_operation(self: &Arc<Self>) -> Result<Arc<BrowserOperation>, String> {
        let id = browser_account::reserve(&self.runtime).map_err(|e| e.to_string())?;
        Ok(Arc::new(BrowserOperation {
            core: self.clone(),
            id,
        }))
    }

    /// A foreground round and history verification require the same stack as the background worker.
    pub async fn run_sync_action(
        self: Arc<Self>,
        expected: Status,
        action: SyncAction,
    ) -> Result<SyncResult, String> {
        let (send, receive) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name(crate::identity::thread_name("sync-action"))
            .stack_size(crate::sync::engine::SYNC_THREAD_STACK)
            .spawn(move || {
                let _ = send.send(self.sync_action(&expected, action));
            })
            .map_err(|e| e.to_string())?;
        receive
            .await
            .map_err(|_| "Sync action stopped unexpectedly.".to_string())?
    }

    pub(super) fn sync_action(&self, expected: &Status, action: SyncAction) -> Result<SyncResult, String> {
        self.with_env(|env| {
            controller::require_enabled()?;
            let current = controller::status(env)?;
            if !same_scope(expected, &current) {
                return Err(crate::sync::runtime::superseded());
            }
            if current.cooldown_seconds > 0 && !matches!(action, SyncAction::SignOut) {
                return Err(AppError::Other(format!(
                    "Server cooldown. Retry in {} seconds.",
                    current.cooldown_seconds
                )));
            }
            perform(env, &current, action)
        })
        .map_err(|e| e.to_string())
    }
}

/// Whether `value` is a sync server's origin that the page may ask for its sign-in methods: an HTTPS address with nothing
/// after its host and port.
pub fn service_origin(value: &str) -> bool {
    central::wire::origin(value)
}

pub fn migration_available(status: &Status) -> bool {
    status.has_session
        && !status.needs_recovery
        && !status.replacement_pending
        && (status.phase == "enrolled" || (status.phase == "active" && status.needs_reconciliation))
}

fn perform(env: &SyncEnv, status: &Status, action: SyncAction) -> Result<SyncResult, AppError> {
    let unavailable = || {
        AppError::Other(
            "This action is unavailable for the current sync account. Refresh its status.".into(),
        )
    };
    match action {
        SyncAction::Conflicts if status.conflicts > 0 && status.can_sync => {
            central::conflicts::review(env).map(SyncResult::Conflicts)
        }
        SyncAction::ResolveConflict {
            id,
            token,
            choice,
            alias,
        } if status.conflicts > 0 && status.can_sync => {
            central::conflicts::resolve(env, &id, &token, choice, alias.as_deref())?;
            Ok(SyncResult::Notice(
                "Applied the reviewed conflict resolution.",
            ))
        }
        SyncAction::MigrationStatus
        | SyncAction::PrepareMigration
        | SyncAction::ConfirmMigration(_)
        | SyncAction::ContinueMigration
            if migration_available(status) =>
        {
            let scope = central::migration_flow::Scope::from_status(status)?;
            let progress = match action {
                SyncAction::MigrationStatus => central::migration_flow::status(env, &scope)?,
                SyncAction::PrepareMigration => {
                    return central::migration_flow::prepare(env, &scope).map(SyncResult::Migration)
                }
                SyncAction::ConfirmMigration(ticket) => {
                    central::migration_flow::confirm(env, &scope, &ticket)?
                }
                _ => central::migration_flow::advance(env, &scope)?,
            };
            Ok(SyncResult::Migration(MigrationReview {
                progress,
                review: None,
            }))
        }
        SyncAction::Discover(service) if !status.configured => {
            if !central::wire::origin(&service)
                || status.service.as_ref().is_some_and(|s| s != &service)
            {
                return Err(AppError::Other(
                    "Enter the selected sync server's HTTPS origin.".into(),
                ));
            }
            let methods = browser_account::capabilities(&service)?;
            Ok(SyncResult::Methods {
                passkey: methods.passkey,
                oidc: methods.oidc,
                service,
            })
        }
        SyncAction::SignIn {
            service,
            method,
            operation,
        } if (!status.has_session || !status.account_authenticated)
            && central::wire::origin(&service)
            && status.service.as_ref().is_none_or(|s| s == &service) =>
        {
            browser_account::sign_in(env, &service, method, &operation.id, open_browser)?;
            automatic::start(env)?;
            Ok(SyncResult::Notice(
                "Signed in and enabled automatic encrypted sync.",
            ))
        }
        SyncAction::Password(password)
            if matches!(
                status.automatic_phase,
                "password_setup" | "password_unlock" | "password_recovery"
            ) =>
        {
            if password.is_empty() || password.len() > 1024 {
                return Err(AppError::Other(
                    "Enter a sync password of at most 1024 bytes.".into(),
                ));
            }
            automatic::password(env, &password)?;
            Ok(SyncResult::Notice("Sync password accepted."))
        }
        SyncAction::EnableAutomatic if status.has_session && !status.automatic_sync => {
            automatic::start(env)?;
            Ok(SyncResult::Notice("Enabled automatic encrypted sync."))
        }
        // A round signs in again by itself when it can, so it does not take a session.
        SyncAction::SyncNow
            if status.has_session
                || matches!(status.automatic_phase, "offline" | "ready" | "syncing") =>
        {
            automatic::step(env)?;
            Ok(SyncResult::Notice("Sync round finished."))
        }
        SyncAction::RefreshAccount if status.has_session || status.account_authenticated => {
            controller::refresh(env)?;
            central::joining::initialize(env)?;
            central::round::sync_once(env)?;
            Ok(SyncResult::Notice("Account refreshed."))
        }
        SyncAction::SignOut if status.configured => {
            controller::sign_out(env)?;
            Ok(SyncResult::Notice("Signed out of this library."))
        }
        SyncAction::AccountDevices if status.account_authenticated => {
            account_access::registry(env).map(SyncResult::Account)
        }
        SyncAction::MembershipDevices
            if status.has_session && status.root_fingerprint.is_some() =>
        {
            devices::registry(env).map(SyncResult::Membership)
        }
        SyncAction::RevokeAccount(selection, operation) if status.account_authenticated => {
            let prepared = account_access::prepare_revoke(env, selection)?;
            browser_account::revoke(env, prepared, &operation.id, open_browser).map(revoke_notice)
        }
        SyncAction::RevokeMembership(selection)
            if status.has_session
                && status.device_id.as_ref() != Some(&selection.device)
                && matches!(status.phase.as_str(), "enrolled" | "active" | "rekey") =>
        {
            devices::revoke(
                env,
                &selection.device,
                &selection.membership_head,
                &selection.authorization_epoch,
                &selection.fingerprint,
            )
            .map(revoke_notice)
        }
        _ => Err(unavailable()),
    }
}

/// A disposable owner for the native window smoke. A fresh library never needs a credential.
#[doc(hidden)]
pub fn isolated_sync_smoke() -> Result<(Arc<DesktopCore>, tempfile::TempDir), String> {
    // Normal startup inspects and locks the selected profile. The smoke owns a fresh in-memory
    // image backed only by this private temporary directory, even in a confined Development build.
    let state = crate::sync::record_runtime::fresh_records("web-1").map_err(|e| e.to_string())?;
    let probe = crate::sync::record_runtime::StartupProbe::Records {
        state: Box::new(state),
        fresh: true,
    };
    let (core, _, root) = isolated_owner(probe)?;
    Ok((core, root))
}

pub(super) fn isolated_owner(
    probe: crate::sync::record_runtime::StartupProbe,
) -> Result<
    (
        Arc<DesktopCore>,
        std::sync::mpsc::Receiver<super::Wake>,
        tempfile::TempDir,
    ),
    String,
> {
    let root = tempfile::tempdir().map_err(|e| e.to_string())?;
    isolated_owner_in(probe, root)
}

pub(super) fn isolated_owner_in(
    probe: crate::sync::record_runtime::StartupProbe,
    root: tempfile::TempDir,
) -> Result<
    (
        Arc<DesktopCore>,
        std::sync::mpsc::Receiver<super::Wake>,
        tempfile::TempDir,
    ),
    String,
> {
    struct NoCredentials;
    impl crate::sync::env::Keychain for NoCredentials {
        fn get(&self, _: &str) -> Result<Option<String>, AppError> {
            Err(AppError::Other("Unexpected smoke credential read.".into()))
        }
        fn set(&self, _: &str, _: &str) -> Result<(), AppError> {
            Err(AppError::Other("Unexpected smoke credential write.".into()))
        }
        fn delete(&self, _: &str) -> Result<(), AppError> {
            Err(AppError::Other(
                "Unexpected smoke credential deletion.".into(),
            ))
        }
    }
    let lock = tempfile::tempfile_in(root.path()).map_err(|e| e.to_string())?;
    lock.try_lock().map_err(|e| e.to_string())?;
    let (core, wake) = DesktopCore::unstarted(
        lock,
        root.path().join("sync-state.json"),
        root.path().join(".ssh"),
        Some(root.path().into()),
        Arc::new(NoCredentials),
        probe,
    )?;
    Ok((core, wake, root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{
        central::{
            authentication::Config,
            client_state::{ProfileData, State},
            credentials::Profile,
            crypto::DeviceKeys,
            membership::Device,
            oidc::OidcConfig,
            workspace::Workspace,
        },
        engine, record_runtime,
        testkit::MemKeychain,
    };

    #[test]
    fn service_origin_accepts_only_a_bare_https_origin() {
        assert!(service_origin("https://sync.example.com"));
        assert!(service_origin("https://sync.example.com:8443"));
        assert!(!service_origin("https://sync.example.com/"));
        assert!(!service_origin("https://sync.example.com/path"));
        assert!(!service_origin("https://frank@sync.example.com"));
        assert!(!service_origin("ftp://sync.example.com"));
        assert!(!service_origin("sync.example.com"));
        assert!(!service_origin(""));
    }

    #[test]
    fn cancellation_is_bound_to_its_browser_operation_and_status_is_local() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("sync-state.json");
        let (core, _worker) = DesktopCore::activate(
            engine::acquire_engine_lock(root.path()).unwrap(),
            path.clone(),
            root.path().join(".ssh"),
            Some(root.path().into()),
            Arc::new(MemKeychain::default()),
        )
        .unwrap();
        let saved = std::fs::read(&path).ok();
        let status = core.sync_status().unwrap();
        assert!(!status.configured);
        assert!(!core.sync_linked());
        assert!(core.sync_action(&status, SyncAction::SyncNow).is_err());
        let first = core.begin_browser_operation().unwrap();
        assert!(core.begin_browser_operation().is_err());
        assert!(core.sync_status().unwrap().login_pending);
        first.cancel();
        let next = core.begin_browser_operation().unwrap();
        drop(first);
        assert!(core.sync_status().unwrap().login_pending);
        drop(next);
        assert!(!core.sync_status().unwrap().login_pending);
        // A sign-in started elsewhere in the program can be cancelled without its operation.
        let other = core.begin_browser_operation().unwrap();
        assert!(core.sync_status().unwrap().login_pending);
        core.cancel_sign_in().unwrap();
        assert!(!core.sync_status().unwrap().login_pending);
        drop(other);
        core.cancel_sign_in().unwrap();
        assert_eq!(std::fs::read(path).ok(), saved);
    }

    #[test]
    fn discovery_account_devices_and_explicit_sync_consent_use_the_isolated_owner() {
        use crate::sync::central::oidc::LoginTokens;
        use serde_json::json;
        let root = tempfile::tempdir().unwrap();
        let (core, _worker) = DesktopCore::activate(
            engine::acquire_engine_lock(root.path()).unwrap(),
            root.path().join("sync-state.json"),
            root.path().join(".ssh"),
            Some(root.path().into()),
            Arc::new(MemKeychain::default()),
        )
        .unwrap();
        let mut server = mockito::Server::new();
        let service = server.url();
        let config = OidcConfig {
            issuer: "https://identity.example.com".into(),
            client_id: "desktop".into(),
            scopes: vec![],
            audience: Some("sync".into()),
        };
        let features = [
            "account-unlock-v1",
            "central-accounts",
            "anchored-membership",
            "exact-revision",
            "operation-receipts",
            "paged-history",
            "signed-rekey",
            "paired-checkpoints",
        ];
        let info = server
            .mock("GET", "/v1/info")
            .with_header("content-type", "application/json")
            .with_body(json!({"protocol":2, "features":features, "oidc":config}).to_string())
            .expect(2)
            .create();
        let before = core.sync_status().unwrap();
        assert!(matches!(
            core.sync_action(&before, SyncAction::Discover(service.clone())),
            Ok(SyncResult::Methods {
                oidc: true,
                passkey: false,
                ..
            })
        ));
        assert!(!core.sync_status().unwrap().configured);
        let profile = Profile::new(&service, &config.issuer, "frank@example.com").unwrap();
        let now = core.with_env(|env| Ok(env.now())).unwrap();
        let register = server
            .mock("POST", "/v1/session")
            .with_header("content-type", "application/json")
            .with_body(
                json!({"account_id":"a".repeat(64), "account_locator":profile.locator,
                "device_state":"pending", "auth_epoch":1, "expires_at_ms":now+300000})
                .to_string(),
            )
            .create();
        let account = server.mock("GET", "/v1/account").with_header("content-type", "application/json")
            .with_body(json!({"account_id":"a".repeat(64),"device_state":"pending","auth_epoch":1,"phase":"ready","proof":null,
                "genesis_hash":null,"pairing_confirmation":null}).to_string()).create();
        let tokens = LoginTokens {
            issuer: config.issuer.clone(),
            subject: "frank@example.com".into(),
            access: Zeroizing::new("synthetic-access".into()),
            refresh: Some(Zeroizing::new("synthetic-refresh".into())),
            nonce: Zeroizing::new("synthetic-nonce".into()),
            expires_in: std::time::Duration::from_secs(300),
        };
        let status = core
            .with_env(|env| controller::establish(env, &service, config, tokens, None))
            .unwrap();
        assert!(status.has_session && !status.automatic_sync);
        let list = server.mock("GET", "/v1/device-access").match_header("authorization", "Bearer synthetic-access")
            .with_header("content-type","application/json")
            .with_body(json!({"account_locator":profile.locator,"auth_epoch":1,"barrier_pending":false,
                "devices":[{"id":status.device_id.clone().unwrap(),"name":"web-1","created_at_ms":100,"state":"pending"}]}).to_string()).create();
        let Ok(SyncResult::Account(devices)) =
            core.sync_action(&status, SyncAction::AccountDevices)
        else {
            panic!("account devices unavailable")
        };
        assert!(devices.devices[0].current);
        assert_eq!(devices.authorization_epoch, "1");
        assert!(core
            .sync_action(&status, SyncAction::EnableAutomatic)
            .is_ok());
        assert!(core.sync_status().unwrap().automatic_sync);
        info.assert();
        register.assert();
        account.assert();
        list.assert();
    }

    #[test]
    fn sign_out_checks_the_reviewed_owner_and_persists_in_the_isolated_workspace() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("sync-state.json");
        let (core, _worker) = DesktopCore::activate(
            engine::acquire_engine_lock(root.path()).unwrap(),
            path.clone(),
            root.path().join(".ssh"),
            Some(root.path().into()),
            Arc::new(MemKeychain::default()),
        )
        .unwrap();
        let before = core.sync_status().unwrap();
        let service = "https://sync.example.com";
        let issuer = "https://identity.example.com";
        let profile = Profile::new(service, issuer, "frank@example.com").unwrap();
        let public = ProfileData {
            origin: service.into(),
            issuer: issuer.into(),
            subject: "frank@example.com".into(),
            locator: profile.locator,
            login: Config::Oidc(OidcConfig {
                issuer: issuer.into(),
                client_id: "desktop".into(),
                scopes: vec![],
                audience: Some("sync".into()),
            }),
        };
        let device = Device {
            id: "a".repeat(32),
            keys: DeviceKeys::generate().unwrap().public(),
        };
        let control = State::new(public, "b".repeat(64), device, 1).unwrap();
        core.with_env(|env| {
            record_runtime::mutate_records(env, |s| {
                let mut s = s.clone();
                s.local.central = Some(Workspace::new(control.clone())?);
                Ok(s)
            })
        })
        .unwrap();
        assert!(core.sync_action(&before, SyncAction::SignOut).is_err());
        let current = core.sync_status().unwrap();
        assert_eq!(current.phase, "setup");
        assert!(core.sync_action(&current, SyncAction::SignOut).is_ok());
        let saved = record_runtime::read_saved_records(&path).unwrap();
        assert_eq!(
            saved.local.central.unwrap().control.phase,
            central::client_state::Phase::SignedOut
        );
        assert_eq!(core.sync_status().unwrap().account_id, current.account_id);
    }
}
