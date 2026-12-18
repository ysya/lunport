//! The native desktop's in-process owner of the active Records workspace.
use std::fs::File;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, OnceLock};

use crate::error::AppError;
use crate::sync::{
    engine::{self, Wake},
    env::{Clock, Keychain, OsKeychain, SyncEnv, SyncEvents, SystemClock},
    record_runtime::{self, StartupProbe},
    runtime::SyncRuntime,
};

pub mod activity;
mod cli_admission;
pub mod ai;
pub mod cloud;
pub mod database_editor;
pub mod earlier_connections;
pub mod groups;
pub(crate) mod database_routes;
#[cfg(all(test, unix))]
mod database_routes_tests;
#[cfg(test)]
mod postgres_test_cluster;
#[cfg(all(test, any(unix, windows)))]
mod offline_tests;
pub mod preferences;
pub mod recent;
pub mod host_files;
pub mod human_cli;
pub mod library_files;
mod records;
pub use records::key_repair;
pub mod sql;
pub mod startup;
pub mod workspace_change;
pub mod sync_ui;
pub mod terminal;
pub mod tunnels;
pub mod updates;
pub mod system;
pub use records::{
    host_problem, tags_from_text, AuthKind, ConnectionCheck, DatabaseSummary, DeployOutcome,
    DeploymentPreview, DeploymentResult, EditableHost, HostAuthentication, HostDetails, HostDraft,
    HostCheckTarget, HostOperation, HostPasswordTarget, HostPasswordValue, InheritedField, InheritedSettings,
    KeyAlgorithm, KeyAuthority, KeyDeletion, KeyDestination, KeyHolder, KeyState, KeySummary,
    LibrarySnapshot, ReviewedDeployment,
};
#[doc(hidden)]
pub use records::{isolated_hosts_smoke, isolated_mutable_hosts_smoke, isolated_preview};

pub struct DesktopCore {
    runtime: SyncRuntime,
    credentials: Arc<dyn Keychain>,
    state_path: PathBuf,
    ssh_dir: PathBuf,
    home: Option<PathBuf>,
    wake: mpsc::Sender<Wake>,
    library_events: tokio::sync::watch::Sender<()>,
    sql: OnceLock<sql::SqlService>,
    terminals: OnceLock<terminal::Services>,
    tunnels: tunnels::NativeTunnels,
    ai: OnceLock<Arc<crate::mcp::McpRuntime>>,
    /// Whether the owner's endpoint serves clients, which the AI access page reports.
    serving: std::sync::atomic::AtomicBool,
    /// The terminals outside the app that connect without being asked about.
    admissions: Arc<cli_admission::Admissions>,
    _ownership: File,
}

impl SyncEvents for DesktopCore {
    fn status(&self) {
        self.library_events.send_replace(());
    }
    fn wake(&self) {
        let _ = self.wake.send(Wake::Now);
    }
    fn wake_after_edit(&self) {
        let _ = self.wake.send(Wake::Edit);
    }
    fn wake_implicit(&self) {
        let _ = self.wake.send(Wake::Implicit);
    }
}

impl DesktopCore {
    pub fn open() -> Result<Arc<Self>, String> {
        match Self::open_for_startup(false)? {
            startup::Launch::Ready(owner) => Ok(owner),
            startup::Launch::Migration(_) => {
                Err("Review the saved workspace migration before opening the library.".into())
            }
        }
    }

    pub fn open_for_startup(hidden: bool) -> Result<startup::Launch, String> {
        let root = crate::fsutil::app_data_root().map_err(|e| e.to_string())?;
        let check_migration = || {
            if crate::identity_migration::native_owner_pending(&root, crate::app_profile::CURRENT)?
            {
                return Err(
                    "Finish the pending Lunport migration before opening the library.".to_string(),
                );
            }
            Ok(())
        };
        check_migration()?;
        let lock = engine::acquire_engine_lock(&root)?;
        check_migration()?;
        // A departing owner may have selected a new workspace during lock acquisition.
        let active = crate::sync::central::server_change::load().map_err(|e| e.to_string())?;
        let path = active.path.clone();
        crate::sync::central::server_change::bind_owner(active).map_err(|e| e.to_string())?;
        let ssh = crate::fsutil::ssh_dir().map_err(|e| e.to_string())?;
        let probe = record_runtime::probe_startup(&path, &engine::default_device_name());
        let (owner, rx) = Self::unstarted(lock, path, ssh, None, Arc::new(OsKeychain), probe)?;
        let gate = startup::RecordsMigration::new(owner, rx)
            .importing_earlier_connections(earlier_connections::folder(&root));
        if gate.status().is_ok_and(|status| status.ready()) {
            Ok(startup::Launch::Ready(gate.enter_with_access(hidden)?))
        } else if hidden {
            Err("Open Lunport to finish reviewing the saved workspace.".into())
        } else {
            Ok(startup::Launch::Migration(Arc::new(gate)))
        }
    }

    fn start_worker(owner: &Arc<Self>, rx: mpsc::Receiver<Wake>) -> Result<(), String> {
        crate::diagnostics::install();
        crate::diagnostics::stage(crate::diagnostics::Stage::Setup);
        let weak = Arc::downgrade(owner);
        engine::spawn_worker(rx, move || {
            let owner = weak.upgrade()?;
            let credentials =
                crate::sync::central::credentials::Background(owner.credentials.as_ref());
            let listener = weak.clone();
            engine::background_round(&owner.env(&credentials), move |id, event| {
                let Some(owner) = listener.upgrade() else { return };
                let wake = crate::sync::central::changes::Changes::event(
                    &mut owner.runtime.core.lock().unwrap().central_poll,
                    id, event, std::time::Instant::now(),
                );
                if let Some(wake) = wake {
                    let _ = owner.wake.send(wake);
                }
            })
        })
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn library_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.library_events.subscribe()
    }

    pub fn set_focused(&self, focused: bool) {
        self.runtime.set_focused(focused, SystemClock.now_ms());
        if focused {
            earlier_connections::shown();
            if self.runtime.core.try_lock().is_ok_and(|core| core.central_poll.needs_focus_pull()) {
                self.wake_implicit();
            }
        }
    }

    #[cfg(test)]
    fn activate(
        lock: File,
        state_path: PathBuf,
        ssh_dir: PathBuf,
        home: Option<PathBuf>,
        credentials: Arc<dyn Keychain>,
    ) -> Result<(Arc<Self>, mpsc::Receiver<Wake>), String> {
        let probe = record_runtime::probe_startup(&state_path, &engine::default_device_name());
        Self::activate_probe(lock, state_path, ssh_dir, home, credentials, probe)
    }

    fn activate_probe(
        lock: File,
        state_path: PathBuf,
        ssh_dir: PathBuf,
        home: Option<PathBuf>,
        credentials: Arc<dyn Keychain>,
        probe: StartupProbe,
    ) -> Result<(Arc<Self>, mpsc::Receiver<Wake>), String> {
        let (owner, rx) = Self::unstarted(lock, state_path, ssh_dir, home, credentials, probe)?;
        if !startup::inspect(&owner)?.ready() {
            return Err("Review the saved workspace migration before opening the library.".into());
        }
        owner.load_account_keys(false)?;
        Ok((owner, rx))
    }

    fn load_account_keys(&self, hidden: bool) -> Result<(), String> {
        let (state, generation) = self
            .with_env(record_runtime::snapshot)
            .map_err(|e| e.to_string())?;
        let background = crate::sync::central::credentials::Background(self.credentials.as_ref());
        let access: &dyn Keychain = if hidden {
            &background
        } else {
            self.credentials.as_ref()
        };
        let keys = record_runtime::read_account_keys(&state, access).map_err(|e| e.to_string())?;
        let mut core = self.runtime.core.lock().unwrap();
        if core.generation != generation {
            return Err("The saved workspace changed. Review it again.".into());
        }
        core.account_keys = keys;
        Ok(())
    }

    fn unstarted(
        lock: File,
        state_path: PathBuf,
        ssh_dir: PathBuf,
        home: Option<PathBuf>,
        credentials: Arc<dyn Keychain>,
        probe: StartupProbe,
    ) -> Result<(Arc<Self>, mpsc::Receiver<Wake>), String> {
        let runtime = SyncRuntime::default();
        {
            let mut core = runtime.core.lock().unwrap();
            record_runtime::activate_probe(&mut core, probe).map_err(|e| e.to_string())?;
        }
        let (wake, rx) = mpsc::channel();
        let owner = Arc::new(Self {
            runtime,
            state_path,
            ssh_dir,
            home,
            credentials,
            wake,
            library_events: tokio::sync::watch::channel(()).0,
            sql: OnceLock::new(),
            terminals: OnceLock::new(),
            tunnels: Default::default(),
            ai: OnceLock::new(),
            serving: std::sync::atomic::AtomicBool::new(false),
            admissions: Default::default(),
            _ownership: lock,
        });
        Ok((owner, rx))
    }

    fn env<'a>(&'a self, credentials: &'a dyn Keychain) -> SyncEnv<'a> {
        SyncEnv {
            runtime: &self.runtime,
            ssh_dir: self.ssh_dir.clone(),
            state_path: self.state_path.clone(),
            home: self.home.clone(),
            keychain: credentials,
            events: self,
            clock: &SystemClock,
            platform: std::env::consts::OS,
        }
    }

    pub fn resume_account(&self) -> Result<(), String> {
        self.with_env(|env| {
            if !crate::sync::central::controller::resume_foreground(env)?
                || crate::sync::central::controller::read_only(env)?
            {
                return Err(AppError::Other(
                    "Sign in or complete account recovery before editing this library.".into(),
                ));
            }
            env.events.wake();
            Ok(())
        })
        .map_err(|e| e.to_string())
    }

    fn with_edit_env<T>(
        &self,
        edit: impl FnOnce(&SyncEnv) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        self.with_env(|env| {
            if crate::sync::central::controller::read_only(env)? {
                return Err(AppError::Other(
                    "Restore this device’s access in Sync before editing this library.".into(),
                ));
            }
            edit(env)
        })
    }

    pub(crate) fn keychain(&self) -> Arc<dyn Keychain> {
        self.credentials.clone()
    }

    pub(crate) fn with_env<T>(
        &self,
        f: impl FnOnce(&SyncEnv) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        f(&self.env(self.credentials.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::testkit::MemKeychain;
    use std::path::Path;

    pub(super) fn open_fixture(
        root: &Path,
        credentials: Arc<dyn Keychain>,
    ) -> Result<Arc<DesktopCore>, String> {
        let lock = engine::acquire_engine_lock(root)?;
        DesktopCore::activate(
            lock,
            root.join("sync-state.json"),
            root.join(".ssh"),
            Some(root.into()),
            credentials,
        )
        .map(|(owner, _)| owner)
    }

    #[test]
    fn unavailable_account_credentials_refuse_a_saved_library() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync-state.json");
        let StartupProbe::Records { mut state, .. } =
            record_runtime::probe_startup(&path, "fixture")
        else {
            panic!("a fresh workspace should be available");
        };
        let phrase = crate::sync::crypto::generate_mnemonic().unwrap();
        let account = crate::sync::crypto::derive_account(&phrase).unwrap();
        state.account = Some(crate::sync::state_v2::AccountState::new(&account.chain_id));
        record_runtime::save_active(&path, &state).unwrap();
        let saved = std::fs::read(&path).unwrap();
        let keys = Arc::new(MemKeychain::default());
        assert!(open_fixture(dir.path(), keys).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), saved);

        struct ForegroundCredential(String);
        impl Keychain for ForegroundCredential {
            fn get(&self, key: &str) -> Result<Option<String>, AppError> {
                assert_eq!(key, crate::sync::state::MNEMONIC_ACCOUNT);
                Ok(Some(self.0.clone()))
            }
            fn set(&self, _: &str, _: &str) -> Result<(), AppError> {
                panic!("unexpected credential write")
            }
            fn delete(&self, _: &str) -> Result<(), AppError> {
                panic!("unexpected credential deletion")
            }
        }
        let reopened = open_fixture(dir.path(), Arc::new(ForegroundCredential(phrase))).unwrap();
        assert!(reopened.snapshot().is_ok());
        assert_eq!(std::fs::read(path).unwrap(), saved);
    }

    #[test]
    fn corrupt_records_remain_untouched_and_release_ownership() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync-state.json");
        std::fs::write(&path, b"invalid").unwrap();
        let keys = Arc::new(MemKeychain::default());
        assert!(open_fixture(dir.path(), keys).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"invalid");
        assert!(engine::acquire_engine_lock(dir.path()).is_ok());
    }

    #[test]
    fn records_survive_reopening_and_stale_edits_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Arc::new(MemKeychain::default());
        let owner = open_fixture(dir.path(), keys.clone()).unwrap();
        let mut draft = HostDraft {
            alias: "web-1".into(),
            hostname: "web-1.example.com".into(),
            user: "frank".into(),
            port: 22,
        };
        let mut changes = owner.library_changes();
        owner.create_host(&draft).unwrap();
        assert!(changes.has_changed().unwrap());
        changes.borrow_and_update();
        let host = owner.snapshot().unwrap().hosts.remove(0);
        draft.port = 2222;
        owner.update_host(&host, &draft).unwrap();
        assert!(owner.update_host(&host, &draft).is_err());
        owner.generate_key("First").unwrap();
        let key = owner.snapshot().unwrap().keys.remove(0);
        owner.rename_key(&key, "Second").unwrap();
        assert!(owner.rename_key(&key, "Third").is_err());
        drop(owner);
        let reopened = open_fixture(dir.path(), keys).unwrap().snapshot().unwrap();
        assert_eq!(reopened.hosts[0].draft, draft);
        assert_eq!(reopened.keys[0].name, "Second");
        assert_eq!(reopened.keys[0].fingerprint, key.fingerprint);
    }
}
