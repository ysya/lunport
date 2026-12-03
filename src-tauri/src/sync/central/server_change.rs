//! Selecting a server starts a separate, empty workspace after restart. No old account,
//! private material, cursor or migration source is relabelled for another service.
use super::{
    crypto,
    wire::{hex, origin},
};
use crate::{error::AppError, fsutil};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::OnceLock,
};

const INDEX: &str = "central-server.json";
const PREFIX: &str = "server-workspace-";
const MAX_INDEX: u64 = 4096;
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    version: u8,
    service: String,
    workspace: String,
}
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Active {
    pub path: PathBuf,
    service: Option<String>,
}
static ACTIVE: OnceLock<Active> = OnceLock::new();
fn invalid() -> AppError {
    AppError::Other("Cannot select the sync server. Check the server URL and local workspace; existing files are unchanged.".into())
}
fn read_selection(root: &Path) -> Result<Option<Selection>, AppError> {
    let path = root.join(INDEX);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(value) => value,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > MAX_INDEX {
        return Err(invalid());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(&path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(MAX_INDEX + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INDEX {
        return Err(invalid());
    }
    let selection: Selection = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if selection.version != 1 || !origin(&selection.service) || !hex(&selection.workspace, 32) {
        return Err(invalid());
    }
    Ok(Some(selection))
}
fn directory(path: &Path, create: bool) -> Result<(), AppError> {
    fsutil::check_write(path)?;
    #[cfg(windows)]
    {
        let _ = crate::sync::central_files_windows::Directory::private(path, create)?;
    }
    #[cfg(not(windows))]
    {
        if create {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(invalid());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
                return Err(invalid());
            }
        }
    }
    Ok(())
}
fn load_at(root: &Path) -> Result<Active, AppError> {
    let Some(selection) = read_selection(root)? else {
        return Ok(Active {
            path: root.join("sync-state.json"),
            service: None,
        });
    };
    let folder = root.join(format!("{PREFIX}{}", selection.workspace));
    directory(&folder, false)?;
    Ok(Active {
        path: folder.join("sync-state.json"),
        service: Some(selection.service),
    })
}
pub(crate) fn load() -> Result<Active, AppError> {
    load_at(&fsutil::app_data_root()?)
}
pub(crate) fn bind(active: Active) {
    let _ = ACTIVE.set(active);
}
/// A reopened native owner must use the process's bound credential and workspace selection.
pub(crate) fn bind_owner(active: Active) -> Result<(), AppError> {
    if ACTIVE.get_or_init(|| active.clone()) != &active {
        return Err(AppError::Other(
            "Restart Lunport to open the newly selected sync server.".into(),
        ));
    }
    Ok(())
}
pub(crate) fn state_path() -> Result<PathBuf, AppError> {
    Ok(match ACTIVE.get() {
        Some(active) => active.clone(),
        None => load()?,
    }
    .path)
}
pub(crate) fn service() -> Option<String> {
    ACTIVE.get().and_then(|active| active.service.clone())
}
pub(crate) fn service_for(path: &Path) -> Option<String> {
    ACTIVE
        .get()
        .filter(|active| active.path == path)
        .and_then(|active| active.service.clone())
}
/// Only the new workspace's sources belong to its first upload. The real SSH config remains
/// available to the explicit SSH-config import; old managed key archives are not imported silently.
pub(crate) fn is_fresh_workspace(path: &Path) -> bool {
    path.parent()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix(PREFIX))
        .is_some_and(|id| hex(id, 32))
}
fn prepare_at(root: &Path, service: &str) -> Result<Selection, AppError> {
    if !origin(service) {
        return Err(invalid());
    }
    fsutil::ensure_dir_secure(root)?;
    let selection = Selection {
        version: 1,
        service: service.into(),
        workspace: crypto::random_id(16)?,
    };
    let folder = root.join(format!("{PREFIX}{}", selection.workspace));
    // Random exclusive workspace names prevent accidental reuse of a previous server's data.
    if folder.try_exists()? {
        return Err(invalid());
    }
    directory(&folder, true)?;
    let state_path = folder.join("sync-state.json");
    let crate::sync::record_runtime::StartupProbe::Records { state, fresh: true } =
        crate::sync::record_runtime::probe_startup(&state_path, "Lunport")
    else {
        return Err(invalid());
    };
    crate::sync::record_runtime::save_active(&state_path, &state)?;
    match crate::sync::record_runtime::probe_startup(&state_path, "Lunport") {
        crate::sync::record_runtime::StartupProbe::Records {
            state: readback,
            fresh: false,
        } if readback == state => {}
        _ => return Err(invalid()),
    }
    Ok(selection)
}

fn publish_at(root: &Path, selection: &Selection) -> Result<(), AppError> {
    let bytes = serde_json::to_vec(selection).map_err(|_| invalid())?;
    fsutil::atomic_write(&root.join(INDEX), &bytes, 0o600)?;
    #[cfg(unix)]
    fs::File::open(root)?.sync_all()?;
    if read_selection(root)?.as_ref() != Some(selection)
        || load_at(root)?.path
            != root
                .join(format!("{PREFIX}{}", selection.workspace))
                .join("sync-state.json")
    {
        return Err(invalid());
    }
    Ok(())
}

fn select_at(root: &Path, service: &str) -> Result<(), AppError> {
    publish_at(root, &prepare_at(root, service)?)
}

/// The old process owns the engine lock until exit. Its immutable active path remains in use.
pub(crate) fn select_for_owner(
    root: &Path,
    expected_path: &Path,
    service: &str,
) -> Result<(), AppError> {
    if load_at(root)?.path != expected_path {
        return Err(invalid());
    }
    let previous = read_selection(root)?;
    let selection = prepare_at(root, service)?;
    publish_or_restore(root, &selection, previous.as_ref(), publish_at)
}

fn publish_or_restore(
    root: &Path,
    selection: &Selection,
    previous: Option<&Selection>,
    publish: impl FnOnce(&Path, &Selection) -> Result<(), AppError>,
) -> Result<(), AppError> {
    let Err(error) = publish(root, selection) else {
        return Ok(());
    };
    if read_selection(root)?.as_ref() == Some(selection) {
        if let Some(old) = previous {
            publish_at(root, old)?;
        } else {
            let path = root.join(INDEX);
            fsutil::check_write(&path)?;
            fs::remove_file(path)?;
            #[cfg(unix)]
            fs::File::open(root)?.sync_all()?;
        }
    }
    Err(error)
}

pub(crate) fn select(service: &str) -> Result<(), AppError> {
    select_at(&fsutil::app_data_root()?, service)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_failed_publication_restores_the_previous_selection_and_retains_old_libraries() {
        let root = tempfile::tempdir().unwrap();
        let serve = "https://sync.example.com";
        let a = prepare_at(root.path(), serve).unwrap();
        let fail_after_write = |root: &Path, selection: &Selection| {
            publish_at(root, selection)?;
            Err(invalid())
        };
        assert!(publish_or_restore(root.path(), &a, None, fail_after_write).is_err());
        assert!(read_selection(root.path()).unwrap().is_none());
        publish_at(root.path(), &a).unwrap();
        let retained = load_at(root.path()).unwrap().path;
        let original = fs::read(&retained).unwrap();
        let b = prepare_at(root.path(), serve).unwrap();
        assert!(publish_or_restore(root.path(), &b, Some(&a), fail_after_write).is_err());
        assert!(read_selection(root.path()).unwrap().as_ref() == Some(&a));
        assert_eq!(fs::read(retained).unwrap(), original);
    }

    #[test]
    fn an_unconfigured_workspace_has_no_distributor_server_or_sign_in_session() {
        use crate::sync::{
            record_runtime,
            testkit::{TestClock, TestDevice},
        };
        let device = TestDevice::new("blank-service", &TestClock::new());
        let env = device.env();
        let probe = record_runtime::probe_startup(&env.state_path, "test");
        record_runtime::activate_probe(&mut env.runtime.core.lock().unwrap(), probe).unwrap();
        let status = super::super::controller::status(&env).unwrap();
        assert!(status.service.is_none());
        assert!(!status.configured && !status.has_session && !status.can_sync);
        assert_eq!(status.phase, "signed_out");
    }
    #[test]
    fn a_server_change_starts_empty_and_does_not_relabel_or_import_old_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::write(root.join("sync-state.json"), b"old account").unwrap();
        fs::write(root.join("vault.json"), b"old protected material").unwrap();
        assert_eq!(load_at(root).unwrap().path, root.join("sync-state.json"));
        select_at(root, "https://new.example.com").unwrap();
        let first = load_at(root).unwrap();
        assert!(is_fresh_workspace(&first.path));
        assert_eq!(first.service.as_deref(), Some("https://new.example.com"));
        let crate::sync::record_runtime::StartupProbe::Records { state, .. } =
            crate::sync::record_runtime::probe_startup(&first.path, "test")
        else {
            panic!()
        };
        assert!(state.account.is_none() && state.spaces.is_empty());
        assert!(
            state.local.central.is_none()
                && state.local.keys.is_empty()
                && state.local.hosts.is_empty()
        );
        assert!(!crate::vault::store::vault_path(&first.path).exists());
        select_at(root, "https://other.example.com").unwrap();
        assert_ne!(load_at(root).unwrap().path, first.path);
        assert!(first.path.is_file());
        assert_eq!(
            fs::read(root.join("sync-state.json")).unwrap(),
            b"old account"
        );
        assert_eq!(
            fs::read(root.join("vault.json")).unwrap(),
            b"old protected material"
        );
    }
    #[test]
    fn bad_urls_corrupt_indices_and_path_escapes_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        for service in [
            "https://example.com/path",
            "https://user@example.com",
            "http://example.com",
            "https://example.com/#x",
            "",
        ] {
            assert!(select_at(root, service).is_err());
            assert!(!root.join(INDEX).exists());
        }
        fs::write(
            root.join(INDEX),
            br#"{"version":1,"service":"https://example.com","workspace":"../outside"}"#,
        )
        .unwrap();
        assert!(load_at(root).is_err());
        fs::write(root.join(INDEX), b"broken").unwrap();
        assert!(load_at(root).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn redirected_or_shared_workspace_is_rejected() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        select_at(root, "https://example.com").unwrap();
        let active = load_at(root).unwrap();
        let folder = active.path.parent().unwrap();
        fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(load_at(root).is_err());
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
        let moved = root.join("old-profile");
        fs::rename(folder, &moved).unwrap();
        symlink(&moved, folder).unwrap();
        assert!(load_at(root).is_err());
    }
}
