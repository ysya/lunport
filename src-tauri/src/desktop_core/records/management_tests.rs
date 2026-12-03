use super::*;
use crate::desktop_core::tests::open_fixture;
use crate::sync::testkit::MemKeychain;
use std::sync::Arc;

fn draft() -> HostDraft {
    HostDraft {
        alias: "web-1".into(),
        hostname: "web-1.example.com".into(),
        user: "frank".into(),
        port: 22,
    }
}
#[test]
fn password_edits_use_the_saved_revision_and_vault_and_keep_values_out_of_records() {
    let root = tempfile::tempdir().unwrap();
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let password = crate::sync::central::crypto::random_id(32).unwrap();
    let target = owner
        .save_editor_host(None, &draft(), HostAuthentication::Password)
        .unwrap();
    let host = owner.snapshot().unwrap().hosts.remove(0);
    assert!(host.password_auth);
    assert!(!owner.host_password_status(&host).unwrap());
    owner
        .change_host_password(&target, Some(HostPasswordValue::new(password.clone())))
        .unwrap();
    assert!(owner.host_password_status(&host).unwrap());
    assert!(
        !std::fs::read_to_string(root.path().join("sync-state.json"))
            .unwrap()
            .contains(&password)
    );
    let mut renamed = draft();
    renamed.alias = "Updated".into();
    let current = owner
        .save_editor_host(Some(&host), &renamed, HostAuthentication::Keep)
        .unwrap();
    assert!(owner.change_host_password(&target, None).is_err());
    let host = owner.snapshot().unwrap().hosts.remove(0);
    assert!(owner.host_password_status(&host).unwrap());
    owner.change_host_password(&current, None).unwrap();
    assert!(!owner.host_password_status(&host).unwrap());
    owner
        .save_editor_host(Some(&host), &renamed, HostAuthentication::Interactive)
        .unwrap();
    assert!(!owner.snapshot().unwrap().hosts.remove(0).password_auth);
}

#[test]
fn key_deletion_reviews_references_and_generation_preserves_protected_key_material() {
    let root = tempfile::tempdir().unwrap();
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let dest = owner.snapshot().unwrap().key_destination;
    owner
        .generate_selected_key(
            "fixture",
            &dest,
            KeyAlgorithm::EcdsaP256,
            "frank@laptop",
            Some(HostPasswordValue::new(
                crate::sync::central::crypto::random_id(16).unwrap(),
            )),
        )
        .unwrap();
    let key = owner.snapshot().unwrap().keys.remove(0);
    assert!(key.kind.contains("ecdsa"));
    assert!(key.expected.has_passphrase);
    owner.rename_key(&key, "renamed").unwrap();
    assert!(owner.review_key_deletion(&key).is_err());
    let key = owner.snapshot().unwrap().keys.remove(0);
    let stale = owner.review_key_deletion(&key).unwrap();
    owner.create_host_with_key(&draft(), Some(&key)).unwrap();
    assert!(owner.delete_reviewed_key(&stale, true).is_err());
    let key = owner.snapshot().unwrap().keys.remove(0);
    let review = owner.review_key_deletion(&key).unwrap();
    assert_eq!(review.affected_hosts, ["web-1"]);
    assert!(owner.delete_reviewed_key(&review, false).is_err());
    owner.delete_reviewed_key(&review, true).unwrap();
    assert!(owner.snapshot().unwrap().keys.iter().all(|k| !k.available));
}
#[test]
fn public_key_deployment_declines_replay_cancellation_and_an_edited_destination() {
    let root = tempfile::tempdir().unwrap();
    let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    core.generate_key("fixture").unwrap();
    let key = core.snapshot().unwrap().keys.remove(0);
    core.create_host_with_key(&draft(), Some(&key)).unwrap();
    let host = core.snapshot().unwrap().hosts.remove(0);
    let preview = core.preview_public_key(&host, &key).unwrap();
    assert_eq!(preview.preview().hostname, host.effective_address);
    assert_eq!(preview.preview().fingerprint, key.fingerprint);
    let other_root = tempfile::tempdir().unwrap();
    let other = open_fixture(other_root.path(), Arc::new(MemKeychain::default())).unwrap();
    assert!(other.confirm_public_key(&preview, true).is_err());
    assert_eq!(
        core.confirm_public_key(&preview, false).unwrap().outcome,
        DeployOutcome::Denied
    );
    assert_eq!(
        core.confirm_public_key(&preview, true).unwrap().outcome,
        DeployOutcome::StalePreview
    );
    let preview = core.preview_public_key(&host, &key).unwrap();
    preview.cancel();
    assert_eq!(
        core.confirm_public_key(&preview, true).unwrap().outcome,
        DeployOutcome::Canceled
    );
    let preview = core.preview_public_key(&host, &key).unwrap();
    let mut changed = draft();
    changed.port = 2222;
    core.update_host(&host, &changed).unwrap();
    assert_eq!(
        core.confirm_public_key(&preview, true).unwrap().outcome,
        DeployOutcome::StalePreview
    );
    assert!(
        std::fs::read_to_string(root.path().join("session-log.jsonl"))
            .unwrap()
            .contains("stale_preview")
    );
}
#[cfg(unix)]
#[test]
fn verification_uses_the_disposable_server_and_accepts_only_its_own_prompt() {
    use crate::{
        desktop_core::terminal::Prompt,
        ssh::testing::harness::{self, Sshd, SshdOptions},
    };
    use std::time::{Duration, Instant};
    let Some(tools) = harness::tools() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let server = Sshd::start(
        &tools,
        SshdOptions {
            extra_config: vec!["ForceCommand false".into()],
            ..Default::default()
        },
    );
    let mut saved = draft();
    saved.hostname = "127.0.0.1".into();
    saved.port = server.port;
    saved.user = server.user.clone();
    core.create_host(&saved).unwrap();
    let host = core.snapshot().unwrap().hosts.remove(0);
    let operation = HostOperation::new();
    let worker = operation.clone();
    let owner = core.clone();
    let thread = std::thread::spawn(move || owner.verify_saved_fingerprint(&host, &worker));
    let deadline = Instant::now() + Duration::from_secs(15);
    let question = loop {
        if let Some(p) = operation.prompt() {
            break p;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(15));
    };
    let Prompt::HostKey(h) = &question else {
        panic!("expected a host-key question before login")
    };
    assert!(HostOperation::new()
        .answer(&question, Some(h.fingerprint.clone()))
        .is_err());
    operation
        .answer(&question, Some(h.fingerprint.clone()))
        .unwrap();
    assert!(thread.join().unwrap().unwrap().contains(&h.fingerprint));
    assert_eq!(
        core.snapshot().unwrap().hosts[0].fingerprint().unwrap().1,
        h.fingerprint
    );
}
