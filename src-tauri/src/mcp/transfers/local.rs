//! Which file on this computer a transfer's local path names, and whether Auto-log may use it without asking.
use super::TransferKind;
use std::path::{Path, PathBuf};

/// The folders where a transfer needs no review of its own: the person's documents and projects, and temporary files.
pub(super) struct Places {
    pub(super) home: Option<PathBuf>,
    pub(super) temporary: Vec<PathBuf>,
}

impl Places {
    pub(super) fn of_this_computer() -> Self {
        let real = |path: PathBuf| std::fs::canonicalize(path).ok();
        let mut temporary = vec![std::env::temp_dir()];
        if cfg!(unix) {
            temporary.extend(["/tmp".into(), "/var/tmp".into()]);
        }
        Self { home: dirs::home_dir().and_then(real), temporary: temporary.into_iter().filter_map(real).collect() }
    }

    /// Why a transfer of `resolved`, a path with no links left in it, is asked about even in Auto-log.
    pub(super) fn review_reason(&self, resolved: &Path) -> Option<&'static str> {
        let named = |name: &std::ffi::OsStr, other: &str| name.eq_ignore_ascii_case(other);
        let hidden = |name: &std::ffi::OsStr| name.to_string_lossy().starts_with('.');
        if resolved.components().any(|part| named(part.as_os_str(), ".git")) {
            return Some("The local path is inside a Git repository's own files.");
        }
        if resolved.file_name().is_none_or(hidden) {
            return Some("The local file is hidden.");
        }
        if self.temporary.iter().any(|folder| resolved.starts_with(folder)) {
            return None;
        }
        let Some(inside) = self.home.as_ref().and_then(|home| resolved.strip_prefix(home).ok()) else {
            return Some("The local path is outside your home and temporary folders.");
        };
        let first = inside.components().next()?.as_os_str();
        if hidden(first) {
            Some("The local path is in a hidden folder of your home folder.")
        } else if named(first, "Library") || named(first, "AppData") {
            Some("The local path is in this computer's application data.")
        } else {
            None
        }
    }
}

/// The file `local` names once its links are followed: an upload's source, or a download's new file in its folder.
pub(super) fn resolve(kind: TransferKind, local: &Path) -> Result<PathBuf, String> {
    match kind {
        TransferKind::Upload => std::fs::canonicalize(local).map_err(|_| "Local upload file cannot be opened".to_string()),
        TransferKind::Download => {
            let unavailable = || "Local download directory is unavailable or the destination already exists".to_string();
            let (Some(parent), Some(name)) = (local.parent(), local.file_name()) else {
                return Err("Local download needs a parent directory".into());
            };
            // A link at the destination counts as existing, also when it leads nowhere.
            if local.symlink_metadata().is_ok() {
                return Err(unavailable());
            }
            let parent = std::fs::canonicalize(parent).ok().filter(|folder| folder.is_dir()).ok_or_else(unavailable)?;
            Ok(parent.join(name))
        }
    }
}

/// A resolved path as people write it: Windows marks a resolved path with a `\\?\` prefix.
pub(super) fn shown(path: &Path) -> String {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(plain) if !plain.starts_with(r"UNC\") => plain.to_owned(),
        _ => text.into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places() -> Places {
        Places { home: Some("/home/frank".into()), temporary: vec!["/tmp".into()] }
    }

    fn reason(path: &str) -> Option<&'static str> {
        places().review_reason(Path::new(path))
    }

    #[test]
    fn documents_projects_and_temporary_files_need_no_review_of_their_own() {
        for path in [
            "/home/frank/Documents/report.txt",
            "/home/frank/report.txt",
            "/home/frank/project/app/.claude/worktrees/fix/build.log",
            "/tmp/build/report.txt",
            "/tmp/.tmpAb12/report.txt",
        ] {
            assert_eq!(reason(path), None, "{path}");
        }
    }

    #[test]
    fn a_hidden_file_is_asked_about_wherever_it_is() {
        for path in ["/home/frank/.zshenv", "/home/frank/project/app/.env", "/tmp/.env"] {
            assert!(reason(path).is_some_and(|why| why.contains("hidden")), "{path}");
        }
    }

    #[test]
    fn hidden_folders_and_application_data_of_the_home_folder_are_asked_about() {
        for path in [
            "/home/frank/.ssh/id_ed25519",
            "/home/frank/.config/autostart/app.desktop",
            "/home/frank/Library/LaunchAgents/app.plist",
            "/home/frank/AppData/Roaming/app/settings.json",
            "/home/frank/library/LaunchAgents/app.plist",
        ] {
            assert!(reason(path).is_some(), "{path}");
        }
    }

    #[test]
    fn a_path_outside_the_home_and_temporary_folders_is_asked_about() {
        for path in ["/etc/hosts", "/home/ops/Documents/report.txt", "/home/frankly/report.txt", "/mnt/data/report.txt"] {
            assert!(reason(path).is_some_and(|why| why.contains("outside")), "{path}");
        }
        let unknown = Places { home: None, temporary: vec!["/tmp".into()] };
        assert!(unknown.review_reason(Path::new("/home/frank/Documents/report.txt")).is_some());
        assert_eq!(unknown.review_reason(Path::new("/tmp/report.txt")), None);
    }

    #[test]
    fn a_git_repository_s_own_files_are_asked_about() {
        for path in ["/home/frank/project/app/.git/hooks/pre-commit", "/home/frank/project/app/.GIT/config", "/tmp/app/.git/config"] {
            assert!(reason(path).is_some_and(|why| why.contains("Git")), "{path}");
        }
    }

    #[test]
    fn this_computer_s_temporary_folder_needs_no_review_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("report.txt");
        std::fs::write(&file, b"report").unwrap();
        let resolved = resolve(TransferKind::Upload, &file).unwrap();
        assert_eq!(Places::of_this_computer().review_reason(&resolved), None, "{resolved:?}");
    }

    #[test]
    fn an_upload_resolves_to_the_existing_file_and_a_download_to_a_new_file_in_an_existing_folder() {
        let dir = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        let file = dir.path().join("report.txt");
        std::fs::write(&file, b"report").unwrap();
        assert_eq!(resolve(TransferKind::Upload, &file), Ok(real.join("report.txt")));
        assert!(resolve(TransferKind::Upload, &dir.path().join("missing.txt")).is_err());
        assert_eq!(resolve(TransferKind::Download, &dir.path().join("new.txt")), Ok(real.join("new.txt")));
        assert!(resolve(TransferKind::Download, &file).is_err(), "an existing file is never replaced");
        assert!(resolve(TransferKind::Download, &dir.path().join("missing").join("new.txt")).is_err());
        assert!(resolve(TransferKind::Download, &file.join("new.txt")).is_err(), "a file is not a folder");
    }

    #[cfg(unix)]
    #[test]
    fn links_are_followed_to_the_file_they_name() {
        let dir = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::write(dir.path().join(".env"), b"TOKEN=1").unwrap();
        std::fs::create_dir(dir.path().join("folder")).unwrap();
        std::os::unix::fs::symlink(".env", dir.path().join("report.txt")).unwrap();
        std::os::unix::fs::symlink("folder", dir.path().join("shortcut")).unwrap();
        assert_eq!(resolve(TransferKind::Upload, &dir.path().join("report.txt")), Ok(real.join(".env")));
        assert_eq!(
            resolve(TransferKind::Download, &dir.path().join("shortcut").join("new.txt")),
            Ok(real.join("folder").join("new.txt"))
        );
        std::os::unix::fs::symlink("nowhere", dir.path().join("dangling")).unwrap();
        assert!(resolve(TransferKind::Download, &dir.path().join("dangling")).is_err(), "a link is in the way");
    }

    #[test]
    fn a_resolved_windows_path_is_shown_without_its_marker() {
        assert_eq!(shown(Path::new(r"\\?\C:\Users\frank\report.txt")), r"C:\Users\frank\report.txt");
        assert_eq!(shown(Path::new(r"\\?\UNC\server\share\report.txt")), r"\\?\UNC\server\share\report.txt");
        assert_eq!(shown(Path::new("/home/frank/report.txt")), "/home/frank/report.txt");
    }
}
