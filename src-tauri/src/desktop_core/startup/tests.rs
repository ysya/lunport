use super::*;
use crate::sync::{
    record_migration::{with_test_step, Step},
    state_v2::{AccountState, SyncStateV2},
    testkit::MemKeychain,
};
use std::{fs, path::Path};

fn gate(root: &Path) -> RecordsMigration {
    let path = root.join("sync-state.json");
    let lock = engine::acquire_engine_lock(root).unwrap();
    let probe = record_runtime::probe_startup(&path, "web-1");
    let (owner, worker) = DesktopCore::unstarted(
        lock,
        path,
        root.join(".ssh"),
        Some(root.to_path_buf()),
        Arc::new(MemKeychain::default()),
        probe,
    )
    .unwrap();
    RecordsMigration::new(owner, worker)
}

fn legacy(root: &Path) {
    fs::create_dir(root.join(".ssh")).unwrap();
    fs::write(
        root.join(".ssh/config"),
        b"Host web-1\n HostName web-1.example.com\n PreferredAuthentications password\n",
    )
    .unwrap();
    let mut state = SyncStateV2::fresh("web-1").unwrap();
    state.device_id = "a".repeat(32);
    fs::write(
        root.join("sync-state.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();
}

#[test]
fn local_review_remains_read_only_until_exact_source_and_compatibility_are_confirmed() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    legacy(root.path());
    legacy(other.path());
    let gate = gate(root.path());
    let other_gate = self::gate(other.path());
    assert!(engine::acquire_engine_lock(root.path()).is_err());
    assert!(gate.enter().is_err());
    let state_path = root.path().join("sync-state.json");
    let source = root.path().join(".ssh/config");
    let original = fs::read(&state_path).unwrap();
    let config = fs::read(&source).unwrap();
    let review = gate.preview(None).unwrap();
    assert!(review.preview().can_confirm);
    assert_eq!(review.preview().host_count, 1);
    let token = review.token().to_owned();
    assert!(other_gate.confirm(review, &token, true).is_err());
    let review = gate.preview(None).unwrap();
    assert!(gate.confirm(review, "stale", true).is_err());
    let review = gate.preview(None).unwrap();
    let token = review.token().to_owned();
    assert!(gate.confirm(review, &token, false).is_err());
    let mut review = gate.preview(None).unwrap();
    let token = review.token().to_owned();
    review.issued = Instant::now() - record_commands::PREVIEW_TTL;
    assert!(gate.confirm(review, &token, true).is_err());
    let review = gate.preview(None).unwrap();
    let token = review.token().to_owned();
    fs::write(
        &source,
        b"Host web-1\n HostName web-1.example.com\n Port 2222\n",
    )
    .unwrap();
    assert!(gate.confirm(review, &token, true).is_err());
    fs::write(&source, &config).unwrap();
    assert_eq!(fs::read(&state_path).unwrap(), original);
    assert!(gate.status().unwrap().pending.is_empty());

    let review = gate.preview(None).unwrap();
    let token = review.token().to_owned();
    let interrupted = with_test_step(
        |step| {
            if step == Step::BeforeStateSave {
                Err(crate::error::AppError::Other("fixture interruption".into()))
            } else {
                Ok(())
            }
        },
        || gate.confirm(review, &token, true),
    );
    assert!(interrupted.is_err());
    drop(gate);
    let gate = self::gate(root.path());
    let status = gate.status().unwrap();
    assert!(!status.can_preview());
    assert!(gate.enter().is_err());
    let journal = &status.pending[0];
    let mut changed = journal.clone();
    changed.phase = "invalid".into();
    assert!(gate.resume(&changed, None).is_err());
    let receipt = gate.resume(journal, None).unwrap();
    assert!(receipt.complete);
    assert!(gate.refresh().unwrap().ready());
    assert!(gate.resume(journal, None).is_err());
    assert_eq!(gate.owner.snapshot().unwrap().hosts[0].draft.alias, "web-1");
    assert_eq!(fs::read(source).unwrap(), config);
}

#[test]
fn an_external_account_marker_and_an_unreadable_file_do_not_start_a_new_migration() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("sync-state.json");
    let mut records = record_runtime::fresh_records("web-1").unwrap();
    records.account = Some(AccountState::new(&"c".repeat(64)));
    records.migration_gate = Some(records_v3::MigrationGate {
        id: "a".repeat(32),
        source_digest: "b".repeat(64),
        phase: records_v3::MigrationPhase::Publishing,
    });
    record_runtime::save_active(&path, &records).unwrap();
    let gate = gate(root.path());
    assert!(!gate.status().unwrap().ready());
    assert!(gate.preview(None).is_err());
    assert!(gate.enter().is_err());
    fs::write(&path, b"{").unwrap();
    assert!(gate.refresh().unwrap().reason.is_some());
    fs::remove_file(&path).unwrap();
    assert!(gate.refresh().is_err());
    records.migration_gate.as_mut().unwrap().phase = records_v3::MigrationPhase::Active;
    record_runtime::save_active(&path, &records).unwrap();
    assert!(gate.refresh().unwrap().ready());
    fs::remove_file(&path).unwrap();
    assert!(gate.enter().err().unwrap().contains("changed after review"));
}
