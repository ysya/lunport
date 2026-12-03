use super::*;
use crate::sync::{record_runtime, testkit::MemKeychain};
use std::{fs, sync::Arc};

#[test]
fn only_the_reviewed_unchanged_owner_can_select_an_empty_separate_library() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let owner =
        crate::desktop_core::tests::open_fixture(root.path(), Arc::new(MemKeychain::default()))
            .unwrap();
    let unrelated =
        crate::desktop_core::tests::open_fixture(other.path(), Arc::new(MemKeychain::default()))
            .unwrap();
    let service = "https://sync.example.com";
    let status = owner.sync_status().unwrap();
    assert!(owner
        .review_separate_library(&status, "https://example.com/path")
        .is_err());
    let review = owner.review_separate_library(&status, service).unwrap();
    assert!(unrelated.commit_separate_library(review).is_err());
    let mut expired = owner.review_separate_library(&status, service).unwrap();
    expired.issued = Instant::now() - record_commands::PREVIEW_TTL;
    assert!(owner.commit_separate_library(expired).is_err());
    let review = owner.review_separate_library(&status, service).unwrap();
    owner
        .create_host(&crate::desktop_core::HostDraft {
            alias: "web-1".into(),
            hostname: "web-1.example.com".into(),
            user: "frank".into(),
            port: 22,
        })
        .unwrap();
    assert!(owner.commit_separate_library(review).is_err());
    assert!(!root.path().join("central-server.json").exists());
    let before = fs::read(root.path().join("sync-state.json")).unwrap();
    let review = owner
        .review_separate_library(&owner.sync_status().unwrap(), service)
        .unwrap();
    assert_eq!(review.hosts, 1);
    owner.commit_separate_library(review).unwrap();
    let selection: serde_json::Value =
        serde_json::from_slice(&fs::read(root.path().join("central-server.json")).unwrap())
            .unwrap();
    assert_eq!(selection["service"], service);
    let separate = root
        .path()
        .join(format!(
            "server-workspace-{}",
            selection["workspace"].as_str().unwrap()
        ))
        .join("sync-state.json");
    let new_state = record_runtime::read_saved_records(&separate).unwrap();
    assert!(
        new_state.account.is_none()
            && new_state.local.central.is_none()
            && new_state.local.hosts.is_empty()
    );
    assert_eq!(
        fs::read(root.path().join("sync-state.json")).unwrap(),
        before
    );
    let stale_owner = owner
        .review_separate_library(&owner.sync_status().unwrap(), service)
        .unwrap();
    assert!(owner.commit_separate_library(stale_owner).is_err());
}
