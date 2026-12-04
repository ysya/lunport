use super::*;
use crate::sync::{
    record_groups, record_repository as repo, records_v3::HostScope, testkit::MemKeychain,
};
use std::sync::Arc;

fn fixture() -> (Arc<DesktopCore>, tempfile::TempDir) {
    let root = tempfile::tempdir().unwrap();
    (
        crate::desktop_core::tests::open_fixture(root.path(), Arc::new(MemKeychain::default()))
            .unwrap(),
        root,
    )
}

fn seed(core: &DesktopCore) {
    core.with_env(|env| record_runtime::mutate_records(env, |state| {
        let scope = HostScope::Local;
        let group = record_groups::create_group(state, "aaaaaaaaaaaaaaaa", scope.clone(),
            serde_json::from_value(serde_json::json!({"schema":1, "name":"Engineering", "defaults":{"port":2222}})).unwrap(), true, 12)
            .map_err(|e| AppError::Other(e.to_string()))?;
        repo::create_host(&group, "bbbbbbbbbbbbbbbb", scope,
            serde_json::from_value(serde_json::json!({"schema":3, "group_id":"aaaaaaaaaaaaaaaa", "inherit":["port"], "alias":"web-1","hostname":"web-1.example.com","auth":"password"})).unwrap(), 13)
            .map_err(|e| AppError::Other(e.to_string()))
    })).unwrap();
}

#[test]
fn saved_time_reads_as_the_web_interface_shows_a_saved_workspace() {
    use chrono::TimeZone;
    let morning = chrono::Utc.with_ymd_and_hms(2026, 12, 4, 9, 5, 0).unwrap();
    assert_eq!(saved_time_in(morning), "12/4/2026, 9:05:00 AM");
    let evening = chrono::Utc.with_ymd_and_hms(2026, 1, 15, 21, 30, 7).unwrap();
    assert_eq!(saved_time_in(evening), "1/15/2026, 9:30:07 PM");
    assert!(!saved_time(0).is_empty());
}

#[test]
fn settings_export_import_requires_current_source_owner_generation_and_token() {
    let (source, _src) = fixture();
    let (dest, _dst) = fixture();
    let out = tempfile::tempdir().unwrap();
    seed(&source);
    let path = out.path().join("settings.json");
    let list = source.saved_libraries().unwrap();
    assert!(list
        .iter()
        .any(|r| r.active && r.hosts == 1 && r.groups == 1));
    let export = source.library_export(Some("original")).unwrap();
    let target = source.review_export_target(&path).unwrap();
    assert!(!target.exists());
    source.save_library_export(export, target).unwrap();
    let saved = fs::read(&path).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&saved).unwrap()["format"],
        "lunport-host-settings"
    );
    let preview = dest.preview_library_import(&path).unwrap();
    assert_eq!(preview.preview().groups.len(), 1);
    assert_eq!(preview.preview().candidates.len(), 1);
    assert!(dest.confirm_library_import(preview, "stale", &[]).is_err());
    let preview = dest.preview_library_import(&path).unwrap();
    let mut expired = dest.preview_library_import(&path).unwrap();
    expired.issued = Instant::now() - record_commands::PREVIEW_TTL;
    let expired_token = expired.token().to_owned();
    assert!(dest
        .confirm_library_import(expired, &expired_token, &[])
        .is_err());
    let token = preview.token().to_owned();
    assert!(source.confirm_library_import(preview, &token, &[]).is_err());
    let preview = dest.preview_library_import(&path).unwrap();
    let token = preview.token().to_owned();
    dest.with_env(|env| {
        record_runtime::mutate_records(env, |state| {
            record_groups::create_group(
                state,
                "cccccccccccccccc",
                HostScope::Local,
                serde_json::from_value(serde_json::json!({"schema": 1, "name": "Operations"}))
                    .unwrap(),
                true,
                13,
            )
            .map_err(|e| AppError::Other(e.to_string()))
        })
    })
    .unwrap();
    assert!(dest.confirm_library_import(preview, &token, &[]).is_err());
    let preview = dest.preview_library_import(&path).unwrap();
    let token = preview.token().to_owned();
    fs::write(&path, b"{}").unwrap();
    assert!(dest.confirm_library_import(preview, &token, &[]).is_err());
    fs::write(&path, &saved).unwrap();
    let preview = dest.preview_library_import(&path).unwrap();
    let token = preview.token().to_owned();
    let receipt = dest.confirm_library_import(preview, &token, &[]).unwrap();
    assert_eq!(
        (
            receipt.host_ids.len(),
            receipt.group_ids.len(),
            receipt.copied_key_ids.len()
        ),
        (1, 1, 0)
    );
    let host = dest
        .snapshot()
        .unwrap()
        .hosts
        .into_iter()
        .find(|h| h.draft.alias == "web-1")
        .unwrap();
    assert_eq!(host.effective_port, 2222);
    assert_eq!(
        host.group_id.as_deref(),
        Some(receipt.group_ids[0].as_str())
    );
    assert_eq!(fs::read(path).unwrap(), saved);
}

#[test]
fn confined_exports_reject_other_directories_changed_replacements_and_links() {
    let (core, root) = fixture();
    seed(&core);
    let other = tempfile::tempdir().unwrap();
    crate::fsutil::with_test_write_policy(
        crate::write_policy::WritePolicy::Confined {
            root: root.path().into(),
        },
        || {
            let export = core.library_export(None).unwrap();
            assert_eq!(export.directory, root.path().join("exports"));
            assert!(core
                .review_export_target(&other.path().join("file.json"))
                .is_err());
            assert!(core
                .review_export_target(&root.path().join("sync-state.json"))
                .is_err());
            assert!(core
                .review_export_target(&export.directory.join("key.pem"))
                .is_err());
            for file in [
                ".hidden.json",
                "invalid:name.json",
                "sub/../escape.json",
                "invalid\n.json",
            ] {
                assert!(core
                    .review_export_target(&export.directory.join(file))
                    .is_err());
            }
            let late_file = export.directory.join("late.json");
            let missing = core.review_export_target(&late_file).unwrap();
            fs::write(&late_file, b"appeared after confirmation").unwrap();
            assert!(core
                .save_library_export(core.library_export(None).unwrap(), missing)
                .is_err());
            assert_eq!(fs::read(late_file).unwrap(), b"appeared after confirmation");
            let path = export.directory.join("settings.json");
            let target = core.review_export_target(&path).unwrap();
            core.save_library_export(export, target).unwrap();
            let target = core.review_export_target(&path).unwrap();
            assert!(target.exists());
            fs::write(&path, b"changed after confirmation").unwrap();
            assert!(core
                .save_library_export(core.library_export(None).unwrap(), target)
                .is_err());
            assert_eq!(fs::read(&path).unwrap(), b"changed after confirmation");
            let target = core.review_export_target(&path).unwrap();
            core.save_library_export(core.library_export(None).unwrap(), target)
                .unwrap();
            #[cfg(unix)]
            {
                let foreign = other.path().join("untouched.json");
                fs::write(&foreign, b"unchanged").unwrap();
                let leaf = root.path().join("exports").join("linked.json");
                std::os::unix::fs::symlink(&foreign, &leaf).unwrap();
                assert!(core.review_export_target(&leaf).is_err());
                let linked = root.path().join("exports").join("hardlinked.json");
                fs::hard_link(&path, &linked).unwrap();
                assert!(core.review_export_target(&linked).is_err());
                fs::remove_file(linked).unwrap();
                let bound = core.review_export_target(&path).unwrap();
                let export = core.library_export(None).unwrap();
                let large = root.path().join("exports").join("large.json");
                let file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&large)
                    .unwrap();
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .unwrap();
                file.set_len(crate::sync::records_v3::importer::MAX_FILE_BYTES as u64 + 1)
                    .unwrap();
                assert!(core.review_export_target(&large).is_err());
                fs::rename(root.path().join("exports"), root.path().join("moved")).unwrap();
                std::os::unix::fs::symlink(other.path(), root.path().join("exports")).unwrap();
                assert!(core.save_library_export(export, bound).is_err());
                assert!(core.library_export(None).is_err());
                assert_eq!(fs::read(foreign).unwrap(), b"unchanged");
                assert!(!other.path().join("settings.json").exists());
            }
        },
    );
}
