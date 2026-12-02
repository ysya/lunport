//! A person's browsing of a saved host's folders and single-file transfers from the desktop.
use super::{terminal::Prompt, DesktopCore, HostOperation};
pub use crate::session::files::Direction as TransferDirection;
use crate::session::files::{self, Route};
use crate::sync::record_runtime;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Folder,
    File,
    Link,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
}

/// A folder as the server names it, with its entries in the server's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteFolder {
    pub path: String,
    pub entries: Vec<RemoteEntry>,
}

impl From<crate::ssh::RemoteListing> for RemoteFolder {
    fn from(listing: crate::ssh::RemoteListing) -> Self {
        Self {
            path: listing.path,
            entries: listing
                .entries
                .into_iter()
                .map(|entry| RemoteEntry {
                    kind: match entry.kind.as_str() {
                        "directory" => EntryKind::Folder,
                        "file" => EntryKind::File,
                        "symlink" => EntryKind::Link,
                        _ => EntryKind::Other,
                    },
                    name: entry.name,
                    size: entry.size,
                })
                .collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferProgress {
    pub bytes: u64,
    /// The size the transfer is expected to reach, when the source reported one.
    pub total: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct FileTransfer {
    pub direction: TransferDirection,
    pub local_path: PathBuf,
    pub remote_path: String,
    /// Replaces an existing remote file on upload. A download never replaces a local file.
    pub overwrite: bool,
}

/// Questions, cancellation and progress belong to one listing or one transfer.
#[derive(Clone)]
pub struct FileOperation {
    host: HostOperation,
    progress: Arc<Mutex<Option<TransferProgress>>>,
}

impl Default for FileOperation {
    fn default() -> Self {
        Self::new()
    }
}

impl FileOperation {
    pub fn new() -> Self {
        Self {
            host: HostOperation::new(),
            progress: Arc::default(),
        }
    }
    pub fn cancel(&self) {
        self.host.cancel();
    }
    pub fn prompt(&self) -> Option<Prompt> {
        self.host.prompt()
    }
    pub fn answer(&self, prompt: &Prompt, answer: Option<String>) -> Result<(), String> {
        self.host.answer(prompt, answer)
    }
    pub fn progress(&self) -> Option<TransferProgress> {
        *self.progress.lock().unwrap()
    }
}

impl DesktopCore {
    /// The largest single file a transfer may move, in MiB.
    pub fn file_transfer_limit_mib(&self) -> Result<u32, String> {
        Ok(self.ai_runtime()?.file_transfer_limit_mib())
    }

    fn files_available(&self) -> Result<(), String> {
        self.with_env(|env| {
            let _lifecycle = env.runtime.lifecycle.lock().unwrap();
            crate::sync::record_round::require_no_pending_migration(env)?;
            record_runtime::snapshot(env).map(|_| ())
        })
        .map_err(|e| e.to_string())
    }

    /// Lists `path` on the saved host; `.` is the account's home folder.
    pub fn list_host_files(
        self: &Arc<Self>,
        host_id: &str,
        path: &str,
        operation: &FileOperation,
    ) -> Result<RemoteFolder, String> {
        files::check_folder(path)?;
        self.files_available()?;
        let interaction = operation.host.interaction();
        let cancel = operation.host.cancel_token();
        let broker = self.human_broker(interaction, None);
        let route = Route {
            broker: &broker,
            host_id,
            owner: &interaction.owner(cancel.clone()),
            cancel,
        };
        files::list_folder(&route, path).map(Into::into)
    }

    /// Moves one file and returns its size. `operation` reports progress and can cancel it.
    pub fn transfer_host_file(
        self: &Arc<Self>,
        host_id: &str,
        transfer: &FileTransfer,
        operation: &FileOperation,
    ) -> Result<u64, String> {
        let local = transfer
            .local_path
            .to_str()
            .ok_or("Choose an absolute local file path.")?;
        let checked = files::Transfer::between(local, &transfer.remote_path)?;
        self.files_available()?;
        let limit_mib = self.file_transfer_limit_mib()?;
        let interaction = operation.host.interaction();
        let cancel = operation.host.cancel_token();
        let broker = self.human_broker(interaction, None);
        let route = Route {
            broker: &broker,
            host_id,
            owner: &interaction.owner(cancel.clone()),
            cancel,
        };
        let progress = operation.progress.clone();
        let report = move |bytes, total| {
            *progress.lock().unwrap() = Some(TransferProgress { bytes, total });
        };
        checked.run(
            transfer.direction,
            transfer.overwrite,
            &route,
            limit_mib,
            &report,
        )
    }
}

#[cfg(all(test, unix))]
mod tests;
