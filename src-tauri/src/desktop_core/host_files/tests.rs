use super::*;
use crate::desktop_core::{tests::open_fixture, HostDraft};
use crate::session::{app::AppKeyStore, auth::KeyStore};
use crate::ssh::testing::harness::{self, Sshd, SshdOptions};
use crate::sync::testkit::MemKeychain;
use std::path::Path;
use std::time::{Duration, Instant};

const MIB: usize = 1024 * 1024;

struct Fixture {
    core: Arc<DesktopCore>,
    host: String,
    fingerprint: String,
    root: tempfile::TempDir,
    _server: Sshd,
}

/// A library whose only host is a scratch SFTP server that accepts the library's key.
fn fixture() -> Option<Fixture> {
    let tools = harness::tools()?;
    let root = tempfile::tempdir().unwrap();
    let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    core.generate_key("files-key").unwrap();
    let key = core.snapshot().unwrap().keys.remove(0);
    let public = AppKeyStore { app: core.clone() }
        .key(&key.id)
        .unwrap()
        .public_key;
    let server = Sshd::start(
        &tools,
        SshdOptions {
            authorized_keys: vec![public],
            extra_config: vec!["Subsystem sftp internal-sftp".into()],
            ..Default::default()
        },
    );
    core.create_host_with_key(
        &HostDraft {
            alias: "web-1".into(),
            hostname: "127.0.0.1".into(),
            port: server.port,
            user: server.user.clone(),
        },
        Some(&key),
    )
    .unwrap();
    let host = core.snapshot().unwrap().hosts.remove(0).id;
    let fingerprint = crate::ssh::HostKey::from_openssh_line(&server.host_public_lines[0])
        .unwrap()
        .fingerprint;
    Some(Fixture {
        core,
        host,
        fingerprint,
        root,
        _server: server,
    })
}

fn wait_for_prompt(operation: &FileOperation) -> Prompt {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(prompt) = operation.prompt() {
            return prompt;
        }
        assert!(Instant::now() < deadline, "the operation asked nothing");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Runs `work` while a person trusts the expected server key, and reports how many keys were shown.
fn attended<T: Send>(
    fixture: &Fixture,
    operation: &FileOperation,
    work: impl FnOnce() -> T + Send,
) -> (T, usize) {
    std::thread::scope(|scope| {
        let running = scope.spawn(work);
        let mut shown = Vec::new();
        while !running.is_finished() {
            if let Some(Prompt::HostKey(request)) = operation.prompt() {
                assert_eq!(request.fingerprint, fixture.fingerprint);
                if !shown.contains(&request.id) {
                    shown.push(request.id.clone());
                    operation
                        .answer(
                            &Prompt::HostKey(request.clone()),
                            Some(request.fingerprint.clone()),
                        )
                        .unwrap();
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        (running.join().unwrap(), shown.len())
    })
}

fn transfer(
    fixture: &Fixture,
    direction: TransferDirection,
    local: &Path,
    remote: &Path,
    overwrite: bool,
) -> (Result<u64, String>, Option<TransferProgress>) {
    let operation = FileOperation::new();
    let request = FileTransfer {
        direction,
        local_path: local.into(),
        remote_path: remote.to_str().unwrap().into(),
        overwrite,
    };
    let (result, _) = attended(fixture, &operation, || {
        fixture
            .core
            .transfer_host_file(&fixture.host, &request, &operation)
    });
    (result, operation.progress())
}

#[test]
fn invalid_paths_are_refused_before_any_connection() {
    let root = tempfile::tempdir().unwrap();
    let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let operation = FileOperation::new();
    assert_eq!(
        core.list_host_files("web-1", "logs\n", &operation)
            .unwrap_err(),
        "Invalid remote folder path."
    );
    let request = |local: &str, remote: &str| FileTransfer {
        direction: TransferDirection::Upload,
        local_path: local.into(),
        remote_path: remote.into(),
        overwrite: false,
    };
    assert_eq!(
        core.transfer_host_file(
            "web-1",
            &request("report.txt", "/srv/report.txt"),
            &operation
        )
        .unwrap_err(),
        "Choose an absolute local file path."
    );
    let local = root.path().join("report.txt");
    assert_eq!(
        core.transfer_host_file(
            "web-1",
            &request(local.to_str().unwrap(), "/srv/.."),
            &operation
        )
        .unwrap_err(),
        "Invalid remote file path."
    );
    assert!(operation.prompt().is_none() && operation.progress().is_none());
}

#[test]
fn a_saved_host_is_browsed_and_single_files_move_in_both_directions() {
    let Some(fixture) = fixture() else { return };
    let remote = tempfile::tempdir().unwrap();
    let local = tempfile::tempdir().unwrap();
    std::fs::write(remote.path().join("report.txt"), b"hello").unwrap();
    std::fs::create_dir(remote.path().join("logs")).unwrap();
    std::os::unix::fs::symlink("report.txt", remote.path().join("current")).unwrap();
    let list = |path: &Path| {
        let operation = FileOperation::new();
        attended(&fixture, &operation, || {
            fixture
                .core
                .list_host_files(&fixture.host, path.to_str().unwrap(), &operation)
        })
    };

    let (folder, questions) = list(remote.path());
    let folder = folder.unwrap();
    assert_eq!(questions, 1, "an unknown server key is shown once");
    assert_eq!(
        Path::new(&folder.path),
        remote.path().canonicalize().unwrap()
    );
    let kind = |name: &str| folder.entries.iter().find(|entry| entry.name == name);
    assert_eq!(
        kind("report.txt").map(|entry| (entry.kind, entry.size)),
        Some((EntryKind::File, 5))
    );
    assert_eq!(
        kind("logs").map(|entry| entry.kind),
        Some(EntryKind::Folder)
    );
    assert_eq!(
        kind("current").map(|entry| entry.kind),
        Some(EntryKind::Link)
    );
    let (home, questions) = list(Path::new("."));
    assert_eq!(questions, 0, "the trusted key is not shown again");
    assert!(home.unwrap().path.starts_with('/'));
    assert!(list(&remote.path().join("missing")).0.is_err());

    let notes = local.path().join("notes.txt");
    std::fs::write(&notes, b"first draft").unwrap();
    let uploaded = remote.path().join("notes.txt");
    let (sent, progress) = transfer(
        &fixture,
        TransferDirection::Upload,
        &notes,
        &uploaded,
        false,
    );
    assert_eq!(sent, Ok(11));
    assert_eq!(
        progress,
        Some(TransferProgress {
            bytes: 11,
            total: Some(11)
        })
    );
    assert_eq!(std::fs::read(&uploaded).unwrap(), b"first draft");

    std::fs::write(&notes, b"second").unwrap();
    let (refused, progress) = transfer(
        &fixture,
        TransferDirection::Upload,
        &notes,
        &uploaded,
        false,
    );
    assert_eq!(
        refused.unwrap_err(),
        "A remote file with this name already exists. Confirm replacement first."
    );
    assert!(progress.is_none());
    assert_eq!(std::fs::read(&uploaded).unwrap(), b"first draft");
    let (replaced, _) = transfer(&fixture, TransferDirection::Upload, &notes, &uploaded, true);
    assert_eq!(replaced, Ok(6));
    assert_eq!(std::fs::read(&uploaded).unwrap(), b"second");
    let (folder_name, _) = transfer(
        &fixture,
        TransferDirection::Upload,
        &notes,
        &remote.path().join("logs"),
        true,
    );
    assert_eq!(
        folder_name.unwrap_err(),
        "The remote destination is not a regular file."
    );
    assert!(remote.path().join("logs").is_dir());

    let saved = local.path().join("report.txt");
    let source = remote.path().join("report.txt");
    let (received, progress) = transfer(
        &fixture,
        TransferDirection::Download,
        &saved,
        &source,
        false,
    );
    assert_eq!(received, Ok(5));
    assert_eq!(
        progress,
        Some(TransferProgress {
            bytes: 5,
            total: Some(5)
        })
    );
    assert_eq!(std::fs::read(&saved).unwrap(), b"hello");

    std::fs::write(&source, b"changed").unwrap();
    let (kept, _) = transfer(&fixture, TransferDirection::Download, &saved, &source, true);
    assert_eq!(
        kept.unwrap_err(),
        "Choose an unused local file name in an existing folder."
    );
    assert_eq!(std::fs::read(&saved).unwrap(), b"hello");
    let (missing, _) = transfer(
        &fixture,
        TransferDirection::Download,
        &local.path().join("absent.txt"),
        &remote.path().join("absent.txt"),
        false,
    );
    assert_eq!(
        missing.unwrap_err(),
        "The remote file is no longer available."
    );
    let (folder_source, _) = transfer(
        &fixture,
        TransferDirection::Download,
        &local.path().join("logs"),
        &remote.path().join("logs"),
        false,
    );
    assert_eq!(
        folder_source.unwrap_err(),
        "The remote file is no longer available."
    );
    let mut kept: Vec<_> = std::fs::read_dir(local.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    kept.sort();
    assert_eq!(kept, ["notes.txt", "report.txt"]);
}

#[test]
fn transfers_keep_to_the_saved_limit_and_stop_when_cancelled() {
    let Some(fixture) = fixture() else { return };
    assert_eq!(fixture.core.file_transfer_limit_mib(), Ok(1024));
    fixture.core.set_ai_transfer_limit(1).unwrap();
    assert_eq!(fixture.core.file_transfer_limit_mib(), Ok(1));
    let remote = tempfile::tempdir().unwrap();
    let local = tempfile::tempdir().unwrap();
    let large = local.path().join("large.bin");
    std::fs::write(&large, vec![7; MIB + 1]).unwrap();
    let request = |direction, local_path: &Path, name: &str| FileTransfer {
        direction,
        local_path: local_path.into(),
        remote_path: remote.path().join(name).to_str().unwrap().into(),
        overwrite: false,
    };

    let operation = FileOperation::new();
    let upload = request(TransferDirection::Upload, &large, "large.bin");
    assert_eq!(
        fixture
            .core
            .transfer_host_file(&fixture.host, &upload, &operation)
            .unwrap_err(),
        "Choose a regular file no larger than 1 MiB."
    );
    assert!(
        operation.prompt().is_none(),
        "an oversized upload never connects"
    );

    // The first question of a connection is the unknown server key. Leaving it open holds the transfer before any byte moves.
    std::fs::write(remote.path().join("report.txt"), b"hello").unwrap();
    let target = local.path().join("report.txt");
    let download = request(TransferDirection::Download, &target, "report.txt");
    let operation = FileOperation::new();
    let stopped = std::thread::scope(|scope| {
        let running = scope.spawn(|| {
            fixture
                .core
                .transfer_host_file(&fixture.host, &download, &operation)
        });
        let prompt = wait_for_prompt(&operation);
        operation.cancel();
        assert_eq!(
            operation.answer(&prompt, Some(fixture.fingerprint.clone())),
            Err("The operation has ended.".into())
        );
        running.join().unwrap()
    });
    assert!(stopped.is_err());
    assert!(operation.progress().is_none());
    assert_eq!(
        std::fs::read_dir(local.path()).unwrap().count(),
        1,
        "a cancelled download leaves nothing beside the upload source"
    );
    let ended = FileOperation::new();
    ended.cancel();
    assert!(fixture
        .core
        .list_host_files(&fixture.host, ".", &ended)
        .is_err());

    std::fs::write(remote.path().join("large.bin"), vec![7; MIB + 1]).unwrap();
    let oversized = local.path().join("copy.bin");
    let (refused, progress) = transfer(
        &fixture,
        TransferDirection::Download,
        &oversized,
        &remote.path().join("large.bin"),
        false,
    );
    assert_eq!(refused.unwrap_err(), "Remote file exceeds 1 MiB.");
    assert!(progress.is_none() && !oversized.exists());
    let (allowed, _) = transfer(
        &fixture,
        TransferDirection::Download,
        &target,
        &remote.path().join("report.txt"),
        false,
    );
    assert_eq!(allowed, Ok(5));
    assert_eq!(std::fs::read(&target).unwrap(), b"hello");
}
