//! Offline host and Group settings export. Reads public cached records without contacting a relay or Vault.
pub mod workspaces;
use crate::error::AppError;

#[derive(serde::Serialize)]
pub struct ExportReceipt {
    path: String,
    hosts: usize,
    groups: usize,
}

pub(crate) fn write_export(
    path: &std::path::Path,
    root: &std::path::Path,
    json: &str,
) -> Result<(), AppError> {
    let parent = path
        .parent()
        .ok_or_else(|| AppError::Other("Choose a host export file.".into()))?
        .canonicalize()?;
    // A settings export must never replace a live or retained application workspace.
    if parent.starts_with(root.canonicalize()?) {
        return Err(AppError::Other(
            "Save the host export outside the Lunport application data folder.".into(),
        ));
    }
    crate::fsutil::atomic_write(path, json.as_bytes(), 0o600)
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn export_cannot_replace_a_retained_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("app");
        std::fs::create_dir(&root).unwrap();
        let state = root.join("sync-state.json");
        std::fs::write(&state, b"original").unwrap();
        assert!(write_export(&state, &root, "export").is_err());
        assert_eq!(std::fs::read(&state).unwrap(), b"original");
        let export = dir.path().join("hosts.json");
        write_export(&export, &root, "export").unwrap();
        assert_eq!(std::fs::read(export).unwrap(), b"export");
    }
}
