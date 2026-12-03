//! An explicitly approved server change starts an empty library in a new desktop process.
use super::{sync_ui::same_scope, DesktopCore};
use crate::{
    error::AppError,
    sync::{
        central::{
            controller::{self, Status},
            server_change, wire,
        },
        record_commands, record_groups, record_repository, record_runtime,
    },
};
use std::{path::PathBuf, sync::Mutex, time::Instant};

mod handoff;
pub use handoff::dispatch;

pub struct WorkspaceReview {
    owner: PathBuf,
    status: Status,
    generation: u64,
    issued: Instant,
    service: String,
    pub hosts: usize,
    pub groups: usize,
    pub keys: usize,
}
impl WorkspaceReview {
    pub fn service(&self) -> &str {
        &self.service
    }
}

impl DesktopCore {
    pub fn review_separate_library(
        &self,
        expected: &Status,
        service: &str,
    ) -> Result<WorkspaceReview, String> {
        if !wire::origin(service) {
            return Err("Enter a valid HTTPS server origin.".into());
        }
        self.with_env(|env| {
            controller::require_enabled()?;
            let status = controller::status(env)?;
            if !same_scope(&status, expected) || status.login_pending || status.syncing {
                return Err(AppError::Other(
                    "Wait for current sync activity to finish, then review the workspace again."
                        .into(),
                ));
            }
            let (state, generation) = record_runtime::snapshot(env)?;
            let count_error =
                |e: record_repository::RepositoryError| AppError::Other(e.to_string());
            Ok(WorkspaceReview {
                owner: self.state_path.clone(),
                status,
                generation,
                issued: Instant::now(),
                service: service.into(),
                hosts: record_repository::list_hosts(&state)
                    .map_err(count_error)?
                    .len(),
                groups: record_groups::list_groups(&state)
                    .map_err(count_error)?
                    .len(),
                keys: record_repository::list_keys(&state)
                    .map_err(count_error)?
                    .len(),
            })
        })
        .map_err(|e| e.to_string())
    }

    fn commit_separate_library(&self, review: WorkspaceReview) -> Result<(), String> {
        self.with_env(|env| {
            let _life = env.runtime.lifecycle.lock().unwrap();
            controller::require_enabled()?;
            let current = controller::status(env)?;
            let _vault = env.runtime.vault.lock().unwrap();
            let _publication = env.runtime.format_publication.lock().unwrap();
            let core = env.runtime.core.lock().unwrap();
            if self.state_path != review.owner
                || review.issued.elapsed() >= record_commands::PREVIEW_TTL
                || current.login_pending
                || current.syncing
                || !same_scope(&current, &review.status)
                || core.generation != review.generation
                || core.unsaved
                || core.swap_pending
                || core.save_blocked.is_some()
            {
                return Err(AppError::Other(
                    "The reviewed library changed. Review the server and saved settings again."
                        .into(),
                ));
            }
            crate::sync::record_round::require_no_pending_migration(env)?;
            server_change::select_for_owner(self.settings_root()?, &env.state_path, &review.service)
        })
        .map_err(|e| e.to_string())
    }

    /// The app quits only after the replacement process can start and the new selection is durable.
    pub fn change_workspace_on_exit(&self, review: WorkspaceReview) -> Result<(), String> {
        let mut exit_pipe = EXIT_PIPE.lock().unwrap();
        if exit_pipe.is_some() {
            return Err("A workspace restart is already pending.".into());
        }
        let mut child = handoff::Handoff::start()?;
        child.arm()?;
        self.commit_separate_library(review)?;
        self.stop_database_ports_on_quit();
        *exit_pipe = Some(child.detach());
        Ok(())
    }

    /// Opens the same library in a new desktop process once this one has quit, for work only a fresh
    /// start does, such as another attempt at renaming the macOS app bundle. The app quits only after
    /// this returns, so the replacement process can start.
    pub fn restart_on_exit(&self) -> Result<(), String> {
        let mut exit_pipe = EXIT_PIPE.lock().unwrap();
        if exit_pipe.is_some() {
            return Err("A restart is already pending.".into());
        }
        let mut child = handoff::Handoff::start().map_err(|_| {
            "The desktop restart helper could not start. Quit and reopen Lunport instead."
        })?;
        child.arm()?;
        *exit_pipe = Some(child.detach());
        Ok(())
    }
}

// The helper that reopens the desktop reads this pipe's end as the exit of this process.
static EXIT_PIPE: Mutex<Option<std::process::ChildStdin>> = Mutex::new(None);

#[cfg(test)]
mod tests;
