//! User-selected host and Group settings files. Private material is excluded from exports.
use super::DesktopCore;
use crate::{
    error::AppError,
    fsutil,
    sync::{
        central::{
            archive_directory::{ArchiveDirectory, Kind},
            server_change,
        },
        record_commands,
        record_export::{self, workspaces},
        record_import, record_runtime,
        records_v3::importer::saved_hosts,
    },
};
use std::{
    fs,
    io::Write,
    path::{Component, Path, PathBuf},
    time::{Instant, SystemTime},
};

pub use crate::sync::{
    record_export::workspaces::SavedWorkspace,
    record_import::{ImportReceipt, PendingImport},
    records_v3::importer::ImportPreview,
};

pub struct ReviewedImport {
    owner: PathBuf,
    issued: Instant,
    generation: u64,
    token: String,
    prepared: record_import::PreparedImport,
}
impl ReviewedImport {
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn preview(&self) -> &ImportPreview {
        self.prepared.preview()
    }
}

pub struct LibraryExport {
    json: String,
    pub hosts: usize,
    pub groups: usize,
    pub directory: PathBuf,
}

pub struct ExportTarget {
    path: PathBuf,
    previous: Option<FileStamp>,
    confined: Option<(ArchiveDirectory, Option<Vec<u8>>)>,
    root: PathBuf,
}
impl ExportTarget {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn exists(&self) -> bool {
        self.previous.is_some()
    }
}

#[derive(PartialEq)]
struct FileStamp {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(windows)]
    created: u64,
}

fn valid_file(path: &Path) -> Result<Option<FileStamp>, AppError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(AppError::Other("Choose a regular export file.".into()));
        }
    }
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(AppError::Other("Choose a regular export file.".into()));
    }
    Ok(Some(FileStamp {
        len: meta.len(),
        modified: meta.modified()?,
        #[cfg(unix)]
        identity: {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        },
        #[cfg(windows)]
        created: {
            use std::os::windows::fs::MetadataExt;
            meta.creation_time()
        },
    }))
}

/// When a saved workspace was last written, `ms` after the epoch, as this computer's date and time in the form the web
/// interface shows it: `12/4/2026, 9:05:00 AM`.
pub fn saved_time(ms: u64) -> String {
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_millis(ms);
    saved_time_in(chrono::DateTime::<chrono::Local>::from(time))
}

fn saved_time_in<Tz: chrono::TimeZone>(time: chrono::DateTime<Tz>) -> String
where
    Tz::Offset: std::fmt::Display,
{
    time.format("%-m/%-d/%Y, %-I:%M:%S %p").to_string()
}

impl DesktopCore {
    pub(super) fn settings_root(&self) -> Result<&Path, AppError> {
        let parent = self
            .state_path
            .parent()
            .ok_or_else(|| AppError::Other("The library has no data directory.".into()))?;
        if server_change::is_fresh_workspace(&self.state_path) {
            return parent
                .parent()
                .ok_or_else(|| AppError::Other("The library has no workspace root.".into()));
        }
        Ok(parent)
    }

    pub fn saved_libraries(&self) -> Result<Vec<SavedWorkspace>, String> {
        self.settings_root()
            .and_then(|root| workspaces::list(root, &self.state_path))
            .map_err(|e| e.to_string())
    }

    pub fn library_export(&self, workspace: Option<&str>) -> Result<LibraryExport, String> {
        let directory = self.export_directory()?;
        self.with_env(|env| {
            let state = match workspace {
                Some(id) => record_runtime::read_saved_records(&workspaces::source(
                    self.settings_root()?,
                    id,
                )?)?,
                None => record_runtime::snapshot(env)?.0,
            };
            let (json, hosts, groups) =
                saved_hosts::export_state(&state).map_err(|e| AppError::Other(e.to_string()))?;
            Ok(LibraryExport {
                json,
                hosts,
                groups,
                directory,
            })
        })
        .map_err(|e| e.to_string())
    }

    pub fn export_directory(&self) -> Result<PathBuf, String> {
        self.with_env(|env| {
            Ok(if fsutil::writes_are_confined() {
                ArchiveDirectory::open(env, Kind::Exports)?;
                self.state_path.parent().unwrap().join("exports")
            } else {
                self.home
                    .clone()
                    .or_else(dirs::document_dir)
                    .or_else(dirs::home_dir)
                    .unwrap_or_else(std::env::temp_dir)
            })
        })
        .map_err(|e| e.to_string())
    }

    pub fn review_export_target(&self, chosen: &Path) -> Result<ExportTarget, String> {
        self.with_env(|env| {
            if !chosen.is_absolute()
                || chosen
                    .components()
                    .any(|p| matches!(p, Component::ParentDir))
            {
                return Err(AppError::Other(
                    "Choose an absolute export file path.".into(),
                ));
            }
            let name = chosen
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| {
                    !n.starts_with('.')
                        && n.len() <= 255
                        && n.chars()
                            .all(|c| !c.is_control() && !"<>:\"/\\|?*".contains(c))
                })
                .ok_or_else(|| AppError::Other("Choose a valid JSON filename.".into()))?;
            #[cfg(windows)]
            crate::sync::central_files_windows::name(name)?;
            if !chosen
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                return Err(AppError::Other("Choose a .json export filename.".into()));
            }
            let root = self.settings_root()?.canonicalize()?;
            let parent = chosen
                .parent()
                .ok_or_else(|| AppError::Other("Choose an export directory.".into()))?;
            let dir = parent.canonicalize()?;
            let path = dir.join(name);
            let confined = if fsutil::writes_are_confined() {
                let expected = self
                    .state_path
                    .parent()
                    .unwrap()
                    .canonicalize()?
                    .join("exports");
                if dir != expected {
                    return Err(AppError::Other(
                        "Save Development exports in this library's exports folder.".into(),
                    ));
                }
                fsutil::check_write(&path)?;
                let folder = ArchiveDirectory::open(env, Kind::Exports)?;
                let previous = folder.read(name)?;
                Some((folder, previous))
            } else {
                if dir.starts_with(&root) {
                    return Err(AppError::Other(
                        "Save the host export outside the Lunport application data folder.".into(),
                    ));
                }
                None
            };
            let previous = valid_file(&path)?;
            Ok(ExportTarget {
                path,
                previous,
                confined,
                root,
            })
        })
        .map_err(|e| e.to_string())
    }

    pub fn save_library_export(
        &self,
        export: LibraryExport,
        target: ExportTarget,
    ) -> Result<(), String> {
        self.save_reviewed_json(&export.json, target)
    }

    pub(crate) fn save_reviewed_json(
        &self,
        json: &str,
        target: ExportTarget,
    ) -> Result<(), String> {
        let save = || -> Result<(), AppError> {
            let path = &target.path;
            if self.settings_root()?.canonicalize()? != target.root
                || valid_file(path)? != target.previous
            {
                return Err(AppError::Other(
                    "The export destination changed. Choose it again.".into(),
                ));
            }
            if let Some((folder, previous)) = target.confined {
                let name = path.file_name().and_then(|s| s.to_str()).unwrap();
                return folder.write_export(name, json.as_bytes(), previous.as_deref());
            }
            if target.previous.is_some() {
                return record_export::write_export(path, &target.root, json);
            }
            let parent = path.parent().unwrap();
            if parent.canonicalize()? != parent || parent.starts_with(&target.root) {
                return Err(AppError::Other(
                    "The export directory changed. Choose it again.".into(),
                ));
            }
            fsutil::check_write(path)?;
            let mut file = tempfile::NamedTempFile::new_in(parent)?;
            file.write_all(json.as_bytes())?;
            file.as_file().sync_all()?;
            file.persist_noclobber(path).map_err(|e| e.error)?;
            Ok(())
        };
        save().map_err(|e| e.to_string())
    }

    pub fn preview_library_import(&self, path: &Path) -> Result<ReviewedImport, String> {
        self.with_edit_env(|env| {
            let (prepared, generation) = record_commands::prepare_import(env, path)?;
            Ok(ReviewedImport {
                owner: self.state_path.clone(),
                generation,
                issued: Instant::now(),
                token: crate::sync::slot_rules::new_slot_id()?,
                prepared,
            })
        })
        .map_err(|e| e.to_string())
    }

    pub fn confirm_library_import(
        &self,
        review: ReviewedImport,
        token: &str,
        copy_keys: &[String],
    ) -> Result<ImportReceipt, String> {
        self.with_edit_env(|env| {
            if review.owner != self.state_path
                || review.issued.elapsed() >= record_commands::PREVIEW_TTL
                || review.token != token
            {
                return Err(AppError::Other(
                    "Import preview expired. Review this source again.".into(),
                ));
            }
            if record_runtime::snapshot(env)?.1 != review.generation {
                return Err(crate::sync::runtime::superseded());
            }
            let mut prepared = review.prepared;
            for id in copy_keys {
                record_import::select_key_copy(&mut prepared, id)?;
            }
            let receipt =
                record_import::confirm_generation(env, prepared, Some(review.generation))?;
            env.events.status();
            env.events.wake_after_edit();
            Ok(receipt)
        })
        .map_err(|e| e.to_string())
    }

    pub fn pending_library_imports(&self) -> Result<Vec<PendingImport>, String> {
        self.with_env(record_import::pending_imports)
            .map_err(|e| e.to_string())
    }

    pub fn resume_library_import(&self, id: &str) -> Result<ImportReceipt, String> {
        self.with_edit_env(|env| {
            let receipt = record_import::resume(env, id)?;
            env.events.status();
            env.events.wake_after_edit();
            Ok(receipt)
        })
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests;
