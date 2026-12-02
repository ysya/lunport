//! Hold the engine lock without starting desktop services while a saved workspace needs review.
use super::{DesktopCore, Wake};
use crate::sync::{engine, record_commands, record_migration, record_runtime, records_v3};
use std::{
    path::PathBuf,
    sync::{mpsc, Arc, Mutex},
    time::Instant,
};
use zeroize::Zeroizing;

pub use record_migration::{MigrationPreview, MigrationReceipt, PendingMigration};
pub type RecoveryCode = Zeroizing<String>;

pub enum Launch {
    Ready(Arc<DesktopCore>),
    Migration(Arc<RecordsMigration>),
}

pub struct RecordsMigration {
    owner: Arc<DesktopCore>,
    worker: Mutex<Option<mpsc::Receiver<Wake>>>,
    /// Where an earlier build kept PostgreSQL connections for this profile; none for a disposable owner.
    earlier_connections: Option<PathBuf>,
}

pub struct Review {
    owner: PathBuf,
    issued: Instant,
    token: String,
    prepared: record_migration::PreparedMigration,
}

impl Review {
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn preview(&self) -> &MigrationPreview {
        self.prepared.preview()
    }
}

pub struct Status {
    pub legacy: bool,
    pub reason: Option<String>,
    pub pending: Vec<PendingMigration>,
}

impl Status {
    pub fn ready(&self) -> bool {
        !self.legacy && self.pending.is_empty() && self.reason.is_none()
    }

    pub fn can_preview(&self) -> bool {
        self.legacy && self.pending.is_empty() && self.reason.is_none()
    }
}

pub(super) fn inspect(owner: &DesktopCore) -> Result<Status, String> {
    let (legacy, reason) = {
        let runtime = owner.runtime.core.lock().unwrap();
        let reason = match runtime.format {
            record_runtime::RuntimeFormat::Blocked => Some(
                runtime
                    .save_blocked
                    .clone()
                    .unwrap_or_else(|| "The saved workspace could not be opened.".into()),
            ),
            record_runtime::RuntimeFormat::Records => {
                let state = record_runtime::active_state(&runtime).map_err(|e| e.to_string())?;
                records_v3::account_migration_pending(state).then(||
                    "This account has an unfinished Records migration. Resume its local journal, or finish it on the device that started it before opening this library.".into()
                )
            }
            record_runtime::RuntimeFormat::Legacy => None,
        };
        (
            runtime.format == record_runtime::RuntimeFormat::Legacy,
            reason,
        )
    };
    let pending = owner
        .with_env(record_migration::pending_migrations)
        .map_err(|e| e.to_string())?;
    Ok(Status {
        legacy,
        reason,
        pending,
    })
}

impl RecordsMigration {
    pub(super) fn new(owner: Arc<DesktopCore>, worker: mpsc::Receiver<Wake>) -> Self {
        Self {
            owner,
            worker: Mutex::new(Some(worker)),
            earlier_connections: None,
        }
    }

    /// Import the connections an earlier build kept in `dir` once the library opens.
    pub(super) fn importing_earlier_connections(mut self, dir: PathBuf) -> Self {
        self.earlier_connections = Some(dir);
        self
    }

    fn with_gate<T>(&self, op: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        let worker = self.worker.lock().unwrap();
        if worker.is_none() {
            return Err("The workspace has already opened.".into());
        }
        op()
    }

    pub fn status(&self) -> Result<Status, String> {
        self.with_gate(|| inspect(&self.owner))
    }

    pub fn refresh(&self) -> Result<Status, String> {
        self.with_gate(|| {
            let probe = record_runtime::probe_startup(
                &self.owner.state_path,
                &engine::default_device_name(),
            );
            if matches!(
                probe,
                record_runtime::StartupProbe::Records { fresh: true, .. }
            ) {
                return Err(
                    "The original saved workspace is missing. Restore it before refreshing.".into(),
                );
            }
            let mut core = self.owner.runtime.core.lock().unwrap();
            record_runtime::activate_probe(&mut core, probe).map_err(|e| e.to_string())?;
            drop(core);
            inspect(&self.owner)
        })
    }

    pub fn preview(&self, words: Option<Zeroizing<String>>) -> Result<Review, String> {
        self.with_gate(|| {
            if !inspect(&self.owner)?.can_preview() {
                return Err("This workspace has no new migration to preview.".into());
            }
            self.owner
                .with_env(|env| {
                    Ok(Review {
                        owner: self.owner.state_path.clone(),
                        issued: Instant::now(),
                        token: crate::sync::slot_rules::new_slot_id()?,
                        prepared: record_migration::prepare(env, words)?,
                    })
                })
                .map_err(|e| e.to_string())
        })
    }

    pub fn confirm(
        &self,
        review: Review,
        token: &str,
        compatible: bool,
    ) -> Result<MigrationReceipt, String> {
        self.with_gate(|| {
            if review.owner != self.owner.state_path
                || review.issued.elapsed() >= record_commands::PREVIEW_TTL
                || review.token != token
                || !review.preview().can_confirm
                || !inspect(&self.owner)?.can_preview()
            {
                return Err(
                    "The migration preview changed or expired. Review the saved workspace again."
                        .into(),
                );
            }
            self.owner
                .with_env(|env| {
                    record_migration::confirm(
                        env,
                        review.prepared,
                        record_migration::MigrationConsent {
                            old_clients_stopped_or_compatible: compatible,
                        },
                    )
                })
                .map_err(|e| e.to_string())
        })
    }

    pub fn resume(
        &self,
        journal: &PendingMigration,
        words: Option<Zeroizing<String>>,
    ) -> Result<MigrationReceipt, String> {
        self.with_gate(|| {
            if journal.phase == "invalid" || !inspect(&self.owner)?.pending.contains(journal) {
                return Err("The saved migration changed. Review its current status.".into());
            }
            self.owner
                .with_env(|env| match words {
                    Some(words) => {
                        record_migration::resume_with_code(env, &journal.migration_id, words)
                    }
                    None => record_migration::resume(env, &journal.migration_id),
                })
                .map_err(|e| e.to_string())
        })
    }

    pub fn enter(&self) -> Result<Arc<DesktopCore>, String> {
        self.start(false, true)
    }

    pub(super) fn enter_with_access(&self, hidden: bool) -> Result<Arc<DesktopCore>, String> {
        self.start(hidden, false)
    }

    fn start(&self, hidden: bool, reviewed: bool) -> Result<Arc<DesktopCore>, String> {
        let mut worker = self.worker.lock().unwrap();
        if worker.is_none() || !inspect(&self.owner)?.ready() {
            return Err("Finish reviewing the saved workspace before opening the library.".into());
        }
        // A foreground review can remain open while a user restores or replaces the state file.
        if reviewed {
            let probe = record_runtime::probe_startup(
                &self.owner.state_path,
                &engine::default_device_name(),
            );
            let matches = match probe {
                record_runtime::StartupProbe::Records {
                    state,
                    fresh: false,
                } => {
                    let core = self.owner.runtime.core.lock().unwrap();
                    core.records.as_ref() == Some(state.as_ref())
                }
                _ => false,
            };
            if !matches {
                return Err("The saved workspace changed after review. Recheck it before opening the library.".into());
            }
        }
        self.owner.load_account_keys(hidden)?;
        DesktopCore::start_worker(&self.owner, worker.take().unwrap())?;
        if let Some(dir) = &self.earlier_connections {
            super::earlier_connections::start(&self.owner, dir.clone(), hidden);
        }
        Ok(self.owner.clone())
    }
}

/// Disposable Legacy owner for checking the launch window without profile access.
#[doc(hidden)]
pub fn isolated_migration_smoke() -> Result<(Arc<RecordsMigration>, tempfile::TempDir, bool), String>
{
    let v2 = crate::sync::state_v2::SyncStateV2::fresh("web-1").map_err(|e| e.to_string())?;
    let json = serde_json::to_vec(&v2).map_err(|e| e.to_string())?;
    let probe = record_runtime::StartupProbe::Legacy {
        state: records_v3::DecodedState::V2(Box::new(v2)),
    };
    let (owner, rx, root) = super::sync_ui::isolated_owner(probe)?;
    std::fs::write(&owner.state_path, json).map_err(|e| e.to_string())?;
    Ok((
        Arc::new(RecordsMigration::new(owner, rx)),
        root,
        crate::fsutil::writes_are_confined(),
    ))
}

#[cfg(test)]
mod tests;
