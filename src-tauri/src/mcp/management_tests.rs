use super::*;
use crate::session::testing::{Decision, FakeConfirmer, FakeDirectory, FakeKeys, FakeOwner};
use crate::ssh::{
    fake::{default_server_key, FakeEngine},
    AuthMethod,
};
use crate::sync::testkit::MemKeychain;
use crate::sync::{
    testkit::{TestClock, TestDevice},
};
use std::sync::atomic::AtomicUsize;

fn device() -> TestDevice {
    device_with(|state| state)
}
/// A device whose fresh records `edit` changes before they are activated.
fn device_with(edit: impl FnOnce(SyncStateV3) -> SyncStateV3) -> TestDevice {
    let d = TestDevice::new("management", &TestClock::new());
    let record_runtime::StartupProbe::Records { mut state, .. } =
        record_runtime::probe_startup(&d.env().state_path, "management")
    else {
        panic!("fresh records")
    };
    state.relay_url = crate::sync::testkit::RELAY_URL.into();
    record_runtime::activate_probe(
        &mut d.runtime.core.lock().unwrap(),
        record_runtime::StartupProbe::Records {
            state: Box::new(edit(*state)),
            fresh: false,
        },
    )
    .unwrap();
    d
}
fn runtime(mode: ApprovalMode) -> McpRuntime {
    let r = McpRuntime::unsaved();
    *r.policy.lock().unwrap() = McpPolicy {
        enabled: true,
        approval_mode: mode,
        allowed_hosts: BTreeSet::new(),
        ..Default::default()
    };
    r
}
fn input() -> Value {
    json!({"alias":"fixture-web","hostname":"fixture.invalid","user":"ops","port":2222,"tags":["fixture"]})
}
fn snapshot(d: &TestDevice) -> SyncStateV3 {
    record_runtime::snapshot(&d.env()).unwrap().0
}
#[test]
fn creation_always_needs_approval_including_auto_log_and_never_grants_ai_or_pins() {
    for mode in [ApprovalMode::Ask, ApprovalMode::AutoLog] {
        let d = device();
        let r = runtime(mode);
        let asked = AtomicUsize::new(0);
        let value = create(
            &d.env(),
            &r,
            &input(),
            RequestContext::default(),
            &CancelToken::default(),
            &|q| {
                asked.fetch_add(1, Ordering::SeqCst);
                assert!(
                    repo::list_hosts(&snapshot(&d)).unwrap().is_empty(),
                    "nothing saved before consent"
                );
                let proposal = q.host_proposal.as_ref().unwrap();
                assert!(proposal
                    .settings
                    .contains(&("Hostname".into(), "fixture.invalid".into())));
                assert!(proposal.settings.contains(&("Port".into(), "2222".into())));
                assert!(q.command.is_empty());
                ApprovalDecision::Allow
            },
        )
        .unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(value["ai_access_allowed"], false);
        let hosts = repo::list_hosts(&snapshot(&d)).unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].host.payload.alias, "fixture-web");
        assert!(hosts[0].host.payload.host_key.is_none());
        assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());
        assert!(r.records_active.lock().unwrap().is_empty());
    }
}
/// The window words each proposal by its kind: a creation says so.
#[test]
fn the_creation_proposal_says_which_kind_it_is() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let asked = AtomicUsize::new(0);
    let result = create(&d.env(), &r, &input(), RequestContext::default(), &CancelToken::default(), &|q| {
        asked.fetch_add(1, Ordering::SeqCst);
        assert_eq!(q.host_proposal.as_ref().unwrap().kind, proposal_kinds::CREATE_HOST);
        ApprovalDecision::Deny
    });
    assert!(result.is_err());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}
#[test]
fn denied_canceled_expired_and_policy_revoked_creation_leave_no_host() {
    for decision in [
        ApprovalDecision::Deny,
        ApprovalDecision::Cancel,
        ApprovalDecision::TimedOut,
    ] {
        let d = device();
        let r = runtime(ApprovalMode::Ask);
        assert!(create(
            &d.env(),
            &r,
            &input(),
            RequestContext::default(),
            &CancelToken::default(),
            &|_| decision
        )
        .is_err());
        assert!(repo::list_hosts(&snapshot(&d)).unwrap().is_empty());
    }
    for cancel_it in [true, false] {
        let d = device();
        let r = runtime(ApprovalMode::Ask);
        let cancel = CancelToken::default();
        assert!(create(
            &d.env(),
            &r,
            &input(),
            RequestContext::default(),
            &cancel,
            &|_| {
                if cancel_it {
                    cancel.cancel()
                } else {
                    r.policy.lock().unwrap().enabled = false;
                }
                ApprovalDecision::Allow
            }
        )
        .is_err());
        assert!(repo::list_hosts(&snapshot(&d)).unwrap().is_empty());
        assert!(r.records_active.lock().unwrap().is_empty());
    }
}
#[test]
fn private_data_and_duplicate_names_are_rejected_without_requesting_approval() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    for field in [
        "password",
        "private_key",
        "host_key",
        "imported",
        "notes",
        "ai_access_allowed",
    ] {
        let mut p = input();
        p[field] = json!("secret-must-not-be-accepted");
        let error = create(
            &d.env(),
            &r,
            &p,
            RequestContext::default(),
            &CancelToken::default(),
            &|_| panic!("invalid input must not reach approval"),
        )
        .unwrap_err();
        assert!(!error.contains("secret-must-not-be-accepted"));
    }
    create(
        &d.env(),
        &r,
        &input(),
        RequestContext::default(),
        &CancelToken::default(),
        &|_| ApprovalDecision::Allow,
    )
    .unwrap();
    assert!(create(
        &d.env(),
        &r,
        &input(),
        RequestContext::default(),
        &CancelToken::default(),
        &|_| panic!("duplicate alias must be rejected before approval")
    )
    .is_err());
    assert_eq!(repo::list_hosts(&snapshot(&d)).unwrap().len(), 1);
}
#[test]
fn a_concurrent_conflicting_save_cannot_overwrite_the_existing_host() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let result = create(
        &d.env(),
        &r,
        &input(),
        RequestContext::default(),
        &CancelToken::default(),
        &|_| {
            crate::sync::record_commands::edit_records(&d.env(), |s, now| {
                repo::create_host(
                    s,
                    "0000000000000001",
                    HostScope::Local,
                    payload(&input()).unwrap().0,
                    now,
                )
                .map_err(|e| AppError::Other(e.to_string()))
            })
            .unwrap();
            ApprovalDecision::Allow
        },
    );
    assert!(result.is_err());
    let hosts = repo::list_hosts(&snapshot(&d)).unwrap();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].host.id, "0000000000000001");
}
#[test]
fn explicit_verification_requires_host_permission_and_human_trust_even_in_auto_log() {
    for mode in [ApprovalMode::Ask, ApprovalMode::AutoLog] {
        let r = runtime(mode);
        let directory = FakeDirectory::new().with_host(
            "web",
            AuthMethod::Key {
                key_id: "missing".into(),
            },
        );
        let engine = FakeEngine::new();
        let confirmer = FakeConfirmer::deciding(vec![Decision::Trust]);
        let keys = FakeKeys::new();
        let keychain = MemKeychain::default();
        let connector = Connector {
            grants: crate::session::grants::GrantGates::for_tests(),
            directory: &directory,
            engine: &engine,
            confirmer: &confirmer,
            keys: &keys,
            keychain: &keychain,
        };
        assert!(verify(
            &r,
            &connector,
            "web",
            RequestContext::default(),
            &CancelToken::default(),
            &FakeOwner::default(),
            &ensure_allowed,
        )
        .is_err());
        assert!(confirmer.asked().is_empty());
        r.policy
            .lock()
            .unwrap()
            .allowed_hosts
            .insert("id-web".into());
        let value = verify(
            &r,
            &connector,
            "web",
            RequestContext::default(),
            &CancelToken::default(),
            &FakeOwner::default(),
            &ensure_allowed,
        )
        .unwrap();
        assert_eq!(value["fingerprint"], default_server_key().fingerprint);
        // The window names the AI client; nothing runs after a verification, so it
        // has no Auto-log note.
        assert_eq!(
            confirmer.asked().into_iter().map(|question| question.ai).collect::<Vec<_>>(),
            [Some(crate::session::protocol::AiAsker { client: "An unidentified AI client".into(), unreviewed: None, grant: None })],
            "{mode:?}"
        );
        assert!(
            engine.events().is_empty(),
            "verification cannot authenticate, execute or open a shell"
        );
        assert!(r.records_active.lock().unwrap().is_empty());
    }
}
/// What the AI activity page reads of verify_host_key: a refusal in the trust window is the person's, a host whose AI access ended meanwhile
/// is an error, and a request withdrawn meanwhile is canceled.
#[test]
fn verify_host_key_records_refusals_apart_from_errors() {
    use crate::mcp::{McpReview, McpStopKind, McpWindow};
    use crate::session::connect::{HostKeyConfirmer, HostKeyQuestion};
    let stop_of = |r: &McpRuntime| {
        let entry = r.recent.lock().unwrap()[0].clone();
        assert_eq!(entry.review, Some(McpReview::NotAsked));
        assert_eq!(entry.outcome, "host_key_not_verified");
        assert!(entry.at_ms > 0 && entry.at_ms <= entry.completed_at_ms);
        entry.stop.map(|stop| (stop.kind, stop.window))
    };
    let r = runtime(ApprovalMode::Ask);
    r.policy.lock().unwrap().allowed_hosts.insert("id-web".into());
    let directory = FakeDirectory::new().with_host("web", AuthMethod::Password);
    let refuse = FakeConfirmer::deciding(vec![Decision::Refuse]);
    let connector = Connector {
        grants: crate::session::grants::GrantGates::for_tests(),
        directory: &directory,
        engine: &FakeEngine::new(),
        confirmer: &refuse,
        keys: &FakeKeys::new(),
        keychain: &MemKeychain::default(),
    };
    assert!(verify(&r, &connector, "web", RequestContext::default(), &CancelToken::default(), &FakeOwner::default(), &ensure_allowed).is_err());
    assert_eq!(stop_of(&r), Some((McpStopKind::Refused, Some(McpWindow::ServerKey))));

    // Trusted in the window, but the host's AI access ended (or the request was withdrawn) before the key was saved.
    struct Meanwhile<'a>(&'a McpRuntime, bool);
    impl HostKeyConfirmer for Meanwhile<'_> {
        fn confirm(&self, q: &HostKeyQuestion, c: &CancelToken) -> Option<String> {
            if self.1 {
                c.cancel();
            } else {
                self.0.policy.lock().unwrap().allowed_hosts.clear();
            }
            Some(q.fingerprint.clone())
        }
    }
    for (cancel_it, kind) in [(false, McpStopKind::Error), (true, McpStopKind::Canceled)] {
        let r = runtime(ApprovalMode::Ask);
        r.policy.lock().unwrap().allowed_hosts.insert("id-web".into());
        let directory = FakeDirectory::new().with_host("web", AuthMethod::Password);
        let window = Meanwhile(&r, cancel_it);
        let connector = Connector {
            grants: crate::session::grants::GrantGates::for_tests(),
            directory: &directory,
            engine: &FakeEngine::new(),
            confirmer: &window,
            keys: &FakeKeys::new(),
            keychain: &MemKeychain::default(),
        };
        assert!(verify(&r, &connector, "web", RequestContext::default(), &CancelToken::default(), &FakeOwner::default(), &ensure_allowed).is_err());
        assert_eq!(stop_of(&r), Some((kind, None)), "cancel: {cancel_it}");
    }
}

/// verify_host_key on a host that needs a Privileged Access Manager grant asks for one in Lunport's Request-a-grant window,
/// in both modes, and then shows the server key.
#[test]
fn verification_asks_for_the_grant_its_host_needs() {
    use crate::session::testing::{grant_answer, grant_need, NeedsGrant};
    for mode in [ApprovalMode::Ask, ApprovalMode::AutoLog] {
        let r = runtime(mode);
        r.policy.lock().unwrap().allowed_hosts.insert("id-web".into());
        let inner = FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "missing".into() });
        let directory = NeedsGrant::new(&inner, grant_need("web", "acme-verify-302010"));
        let engine = FakeEngine::new();
        let confirmer = FakeConfirmer::deciding(vec![Decision::Trust]);
        let owner = FakeOwner::typing(&[&grant_answer(30, "check the server fingerprint")]);
        let (keys, keychain) = (FakeKeys::new(), MemKeychain::default());
        let connector = Connector {
            grants: crate::session::grants::GrantGates::for_tests(),
            directory: &directory,
            engine: &engine,
            confirmer: &confirmer,
            keys: &keys,
            keychain: &keychain,
        };
        let value = verify(&r, &connector, "web", RequestContext::default(), &CancelToken::default(), &owner, &ensure_allowed).unwrap();
        assert_eq!(value["fingerprint"], default_server_key().fingerprint, "{mode:?}");
        assert_eq!(
            owner.asked().iter().map(|asked| asked.kind).collect::<Vec<_>>(),
            [crate::session::protocol::QuestionKind::Grant],
            "{mode:?}"
        );
        assert_eq!(directory.requested(), [("check the server fingerprint".to_string(), 30 * 60)], "{mode:?}");
    }
}
#[test]
fn records_tool_inventory_is_explicit() {
    let records_value = super::super::tool_definitions();
    let records = records_value.as_array().unwrap();
    let names: Vec<_> = records
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "list_hosts",
            "get_host",
            "ssh_exec",
            "ssh_sudo_exec",
            "create_host",
            "verify_host_key",
            "update_host",
            "set_transport",
            "remove_transport",
            "list_tunnels",
            "create_tunnel",
            "update_tunnel",
            "delete_tunnel",
            "start_tunnel",
            "stop_tunnel",
            "scp_upload",
            "scp_download",
            "list_databases",
            "create_database",
            "update_database",
            "delete_database",
            "start_database",
            "stop_database",
            "query_database",
            "execute_database",
            "list_google_cloud_profiles",
            "set_google_cloud_profile",
            "remove_google_cloud_profile",
            "list_tmux_sessions",
            "list_tmux_panes",
            "read_tmux_pane",
            "create_tmux_session",
            "send_tmux_input"
        ]
    );
}

#[test]
fn revoked_permission_or_cancel_during_trust_never_saves_a_pin() {
    use crate::session::connect::{HostKeyConfirmer, HostKeyQuestion};
    use crate::session::directory::HostDirectory;
    struct Revoke<'a>(&'a McpRuntime, bool);
    impl HostKeyConfirmer for Revoke<'_> {
        fn confirm(&self, q: &HostKeyQuestion, c: &CancelToken) -> Option<String> {
            if self.1 {
                c.cancel();
            } else {
                self.0.policy.lock().unwrap().allowed_hosts.clear();
            }
            Some(q.fingerprint.clone())
        }
    }
    for cancel_it in [true, false] {
        let r = runtime(ApprovalMode::Ask);
        r.policy
            .lock()
            .unwrap()
            .allowed_hosts
            .insert("id-web".into());
        let directory = FakeDirectory::new().with_host("web", AuthMethod::Password);
        let confirmer = Revoke(&r, cancel_it);
        let result = verify(
            &r,
            &Connector {
                grants: crate::session::grants::GrantGates::for_tests(),
                directory: &directory,
                engine: &FakeEngine::new(),
                confirmer: &confirmer,
                keys: &FakeKeys::new(),
                keychain: &MemKeychain::default(),
            },
            "web",
            RequestContext::default(),
            &CancelToken::default(),
            &FakeOwner::default(),
            &ensure_allowed,
        );
        assert!(result.is_err());
        assert!(directory
            .pinned(&crate::ssh::HostId::from("id-web"))
            .unwrap()
            .is_none());
        assert!(r.records_active.lock().unwrap().is_empty());
    }
}

#[test]
fn native_creation_review_discloses_existing_group_access_and_rejects_stale_grant() {
    let group_id = "0000000000000001";
    for revoke in [false, true] {
        let d = device();
        crate::sync::record_commands::edit_records(&d.env(), |state, now| {
            crate::sync::record_groups::create_group(state, group_id, HostScope::Local,
                serde_json::from_value(json!({"schema":1,"name":"Operations","defaults":{}})).unwrap(), true, now)
                .map_err(|e| AppError::Other(e.to_string()))
        }).unwrap();
        let r = runtime(ApprovalMode::AutoLog);
        permissions::change_group(&r.policy, &snapshot(&d), &HostScope::Local, group_id, true, |_| Ok(())).unwrap();
        let mut proposal = input();
        proposal["group_id"] = json!(group_id);
        let value = create(&d.env(), &r, &proposal, RequestContext::default(), &CancelToken::default(), &|request| {
            assert!(request.host_proposal.as_ref().unwrap().settings.contains(&("AI access".into(), "Allowed by existing Group permission".into())));
            if revoke { r.policy.lock().unwrap().allowed_groups.clear(); }
            ApprovalDecision::Allow
        });
        if revoke {
            assert!(value.is_err());
            assert!(repo::list_hosts(&snapshot(&d)).unwrap().is_empty());
        } else {
            assert_eq!(value.unwrap()["ai_access_allowed"], true);
            assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());
        }
    }
}

// ---- AI access with a new host ----

/// A device whose library has the Group `Operations`, and the runtime that allows it for AI clients when `allowed`.
fn grouped(mode: ApprovalMode, allowed: bool) -> (TestDevice, McpRuntime, Value) {
    let group_id = "0000000000000001";
    let d = device();
    crate::sync::record_commands::edit_records(&d.env(), |state, now| {
        crate::sync::record_groups::create_group(state, group_id, HostScope::Local,
            serde_json::from_value(json!({"schema":1,"name":"Operations","defaults":{}})).unwrap(), true, now)
            .map_err(|e| AppError::Other(e.to_string()))
    }).unwrap();
    let r = runtime(mode);
    if allowed {
        permissions::change_group(&r.policy, &snapshot(&d), &HostScope::Local, group_id, true, |_| Ok(())).unwrap();
    }
    let mut proposal = input();
    proposal["group_id"] = json!(group_id);
    (d, r, proposal)
}

fn propose(d: &TestDevice, r: &McpRuntime, input: &Value, approve: &(dyn Fn(&McpPendingRequest) -> ApprovalDecision + Sync)) -> Result<Value, String> {
    create(&d.env(), r, input, RequestContext::default(), &CancelToken::default(), approve)
}

#[test]
fn a_proposed_host_says_what_saving_it_means_for_ai_clients() {
    let seen = |d: &TestDevice, r: &McpRuntime, input: &Value| {
        let seen = Mutex::new(None);
        let _ = propose(d, r, input, &|request| {
            *seen.lock().unwrap() = request.new_host_access.clone();
            ApprovalDecision::Deny
        });
        seen.into_inner().unwrap().expect("a request to save a host says what it means for AI clients")
    };
    for mode in [ApprovalMode::Ask, ApprovalMode::AutoLog] {
        // Outside every allowed Group nothing lets AI clients use the host. The answer may allow it only while each command
        // is still reviewed.
        let access = seen(&device(), &runtime(mode), &input());
        assert_eq!(access, McpNewHostAccess { allowed: false, group: None, mode });
        assert_eq!(access.offers_access(), mode == ApprovalMode::Ask);

        // A Group that is not allowed changes nothing.
        let (d, r, grouped_input) = grouped(mode, false);
        assert_eq!(seen(&d, &r, &grouped_input), McpNewHostAccess { allowed: false, group: None, mode });

        // In an allowed Group the host is usable from the moment it is saved, and there is nothing left to offer.
        let (d, r, grouped_input) = grouped(mode, true);
        let access = seen(&d, &r, &grouped_input);
        assert_eq!(access, McpNewHostAccess { allowed: true, group: Some("Operations".into()), mode });
        assert!(!access.offers_access());
    }
}

#[test]
fn allowing_ai_in_the_answer_saves_the_host_and_allows_only_it() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let other = created(&d, &runtime(ApprovalMode::Ask));
    let mut second = input();
    second["alias"] = json!("fixture-db");
    second["hostname"] = json!("db.fixture.invalid");
    let value = propose(&d, &r, &second, &|_| ApprovalDecision::AllowWithAccess).unwrap();
    let id = value["host"]["id"].as_str().unwrap().to_string();
    assert_ne!(id, other);
    assert_eq!(value["ai_access_allowed"], true);
    assert_eq!(r.policy.lock().unwrap().allowed_hosts, BTreeSet::from([id.clone()]));
    assert!(value["message"].as_str().unwrap().contains("the user allowed AI clients to use it"), "{}", value["message"]);
    // Allowing the host for AI clients trusts no server key.
    assert!(host_of(&d, &id).host.payload.host_key.is_none());
    assert_eq!(r.status().recent[0].outcome, "host_created");
}

#[test]
fn an_approval_without_the_option_leaves_the_host_closed_and_says_where_to_allow_it() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let value = propose(&d, &r, &input(), &|_| ApprovalDecision::Allow).unwrap();
    assert_eq!(value["ai_access_allowed"], false);
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());
    let message = value["message"].as_str().unwrap();
    assert!(message.contains("AI clients cannot use it yet") && message.contains("host's details"), "{message}");
}

#[test]
fn an_answer_that_allows_ai_is_no_approval_where_it_was_not_offered() {
    // Under Auto-log commands on an allowed host run without review, so the host is allowed only from its details.
    let d = device();
    let r = runtime(ApprovalMode::AutoLog);
    let error = propose(&d, &r, &input(), &|_| ApprovalDecision::AllowWithAccess).unwrap_err();
    assert!(error.contains("cannot be allowed with this request"), "{error}");
    assert!(repo::list_hosts(&snapshot(&d)).unwrap().is_empty());
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());

    // A host an allowed Group covers has nothing to allow.
    let (d, r, grouped_input) = grouped(ApprovalMode::Ask, true);
    assert!(propose(&d, &r, &grouped_input, &|_| ApprovalDecision::AllowWithAccess).is_err());
    assert!(repo::list_hosts(&snapshot(&d)).unwrap().is_empty());
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());
}

#[test]
fn auto_log_turned_on_while_the_person_decides_saves_and_allows_nothing() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let result = propose(&d, &r, &input(), &|_| {
        r.policy.lock().unwrap().approval_mode = ApprovalMode::AutoLog;
        ApprovalDecision::AllowWithAccess
    });
    assert!(result.is_err());
    assert!(repo::list_hosts(&snapshot(&d)).unwrap().is_empty());
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());
}

#[test]
fn a_host_that_could_not_be_allowed_is_still_saved_and_says_so() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    // The policy cannot be saved: its folder is a file.
    let folder = tempfile::tempdir().unwrap();
    let blocker = folder.path().join("blocker");
    std::fs::write(&blocker, b"").unwrap();
    *r.policy_store.lock().unwrap() = PolicyStore::File(blocker.join("mcp-policy.json"));
    let value = propose(&d, &r, &input(), &|_| ApprovalDecision::AllowWithAccess).unwrap();
    assert_eq!(value["ai_access_allowed"], false);
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());
    let message = value["message"].as_str().unwrap();
    assert!(message.contains("Host saved") && message.contains("AI access could not be allowed") && message.contains("host's details"), "{message}");
    // The client is told that it failed, not where this computer keeps the settings.
    assert!(message.contains("could not save its AI access settings. The user can allow it"), "{message}");
    assert!(!message.contains("blocker") && !message.contains("os error"), "{message}");
    assert_eq!(repo::list_hosts(&snapshot(&d)).unwrap().len(), 1);
}

#[test]
fn a_saved_host_is_allowed_only_as_the_person_approved_it() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = propose(&d, &r, &input(), &|_| ApprovalDecision::Allow).unwrap()["host"]["id"].as_str().unwrap().to_string();
    let approved = reached(&snapshot(&d), &id).unwrap();

    // The host was changed after it was saved: it goes somewhere the person did not review.
    crate::sync::record_commands::edit_records(&d.env(), |state, now| {
        let host = repo::get_host(state, &id).map_err(|e| AppError::Other(e.to_string()))?;
        let mut payload = host.host.payload.clone();
        payload.hostname = "elsewhere.invalid".into();
        repo::update_host(state, &id, &host.revision, payload, now).map_err(|e| AppError::Other(e.to_string()))
    }).unwrap();
    let cancel = CancelToken::default();
    let error = allow_saved(&d.env(), &r, &id, &approved, &cancel).unwrap_err();
    assert!(error.contains("changed after it was saved"), "{error}");
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());

    // A host that is gone is not allowed either.
    assert!(allow_saved(&d.env(), &r, "00000000000000ff", &approved, &cancel).is_err());
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());

    // As approved, it is allowed.
    let current = reached(&snapshot(&d), &id).unwrap();
    allow_saved(&d.env(), &r, &id, &current, &cancel).unwrap();
    assert!(r.policy.lock().unwrap().allowed_hosts.contains(&id));
}

#[test]
fn a_host_reached_through_another_is_allowed_only_while_every_hop_is_as_approved() {
    use crate::sync::transports::tests::{iap, with_zone};
    let jump = "0000000000000001";
    let d = device_with(|state| {
        let bastion = serde_json::from_value(json!({"schema":2,"alias":"bastion","hostname":"bastion.invalid","user":"ops","auth":"password"})).unwrap();
        let next = repo::create_host(&state, jump, HostScope::Local, bastion, 1).unwrap();
        transports::set(&next, jump, None, Some(iap(jump)), 2).unwrap()
    });
    let r = runtime(ApprovalMode::Ask);
    let mut proposal = input();
    proposal["jump"] = json!([jump]);
    let id = propose(&d, &r, &proposal, &|_| ApprovalDecision::Allow).unwrap()["host"]["id"].as_str().unwrap().to_string();
    let approved = reached(&snapshot(&d), &id).unwrap();
    let words = route_label(&snapshot(&d), &id).unwrap();

    // The jump host now starts from another instance. Nothing the window's words for the route show has changed.
    crate::sync::record_commands::edit_records(&d.env(), |state, now| {
        transports::set(state, jump, Some(&iap(jump)), Some(with_zone(iap(jump), "asia-east1-c")), now).map_err(|e| AppError::Other(e.to_string()))
    }).unwrap();
    assert_eq!(route_label(&snapshot(&d), &id).unwrap(), words);
    assert_ne!(reached(&snapshot(&d), &id).unwrap(), approved);
    let error = allow_saved(&d.env(), &r, &id, &approved, &CancelToken::default()).unwrap_err();
    assert!(error.contains("changed after it was saved"), "{error}");
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());
}

#[test]
fn an_answer_that_allows_ai_saves_nothing_when_a_hop_changed_while_the_person_decided() {
    use crate::sync::transports::tests::{iap, with_zone};
    let jump = "0000000000000001";
    let device = || device_with(|state| {
        let bastion = serde_json::from_value(json!({"schema":2,"alias":"bastion","hostname":"bastion.invalid","user":"ops","auth":"password"})).unwrap();
        let next = repo::create_host(&state, jump, HostScope::Local, bastion, 1).unwrap();
        transports::set(&next, jump, None, Some(iap(jump)), 2).unwrap()
    });
    let mut proposal = input();
    proposal["jump"] = json!([jump]);
    let moved = |d: &TestDevice| {
        crate::sync::record_commands::edit_records(&d.env(), |state, now| {
            transports::set(state, jump, Some(&iap(jump)), Some(with_zone(iap(jump), "asia-east1-c")), now).map_err(|e| AppError::Other(e.to_string()))
        }).unwrap();
    };

    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let error = propose(&d, &r, &proposal, &|_| {
        moved(&d);
        ApprovalDecision::AllowWithAccess
    }).unwrap_err();
    assert!(error.contains("changed while awaiting approval"), "{error}");
    assert_eq!(repo::list_hosts(&snapshot(&d)).unwrap().len(), 1, "only the jump host");
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());

    // Unchanged, the same answer saves the host and allows it.
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let value = propose(&d, &r, &proposal, &|_| ApprovalDecision::AllowWithAccess).unwrap();
    assert_eq!(value["ai_access_allowed"], true, "{value}");
}

#[test]
fn a_host_is_allowed_only_once_no_edit_of_the_library_is_under_way() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = propose(&d, &r, &input(), &|_| ApprovalDecision::Allow).unwrap()["host"]["id"].as_str().unwrap().to_string();
    let approved = reached(&snapshot(&d), &id).unwrap();
    let env = d.env();
    let cancel = CancelToken::default();

    // An edit of the library is under way, as another window or a sync makes one.
    let editing = env.runtime.lifecycle.lock().unwrap();
    let (started, starts) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let allowing = scope.spawn(|| {
            started.send(()).unwrap();
            allow_saved(&env, &r, &id, &approved, &cancel)
        });
        starts.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!allowing.is_finished(), "the host was judged while the library was being edited");
        assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());
        // The edit sends the host elsewhere, and only then ends.
        record_runtime::mutate_records(&env, |state| {
            let host = repo::get_host(state, &id).map_err(|e| AppError::Other(e.to_string()))?;
            let mut payload = host.host.payload.clone();
            payload.hostname = "elsewhere.invalid".into();
            repo::update_host(state, &id, &host.revision, payload, 9).map_err(|e| AppError::Other(e.to_string()))
        }).unwrap();
        drop(editing);
        let error = allowing.join().unwrap().unwrap_err();
        assert!(error.contains("changed after it was saved"), "{error}");
    });
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());
}

#[test]
fn the_answer_about_a_saved_host_is_read_while_no_edit_of_the_library_is_under_way() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    let env = d.env();

    // While the library is being edited, a Group could come to allow what the host is being moved out of.
    let editing = env.runtime.lifecycle.lock().unwrap();
    let (started, starts) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let reading = scope.spawn(|| {
            started.send(()).unwrap();
            saved_now(&env, &r)
        });
        starts.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!reading.is_finished(), "the answer was read while the library was being edited");
        // AI access is withdrawn during the edit: the answer has the library and the access of one moment after it.
        r.policy.lock().unwrap().allowed_hosts.clear();
        drop(editing);
        let (state, policy) = reading.join().unwrap().unwrap();
        assert!(!usable(&policy, &state, &repo::get_host(&state, &id).unwrap()));
    });
}

#[test]
fn a_request_ended_while_its_host_was_saved_allows_nothing() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = propose(&d, &r, &input(), &|_| ApprovalDecision::Allow).unwrap()["host"]["id"].as_str().unwrap().to_string();
    let approved = reached(&snapshot(&d), &id).unwrap();

    // The client withdrew the request.
    let cancel = CancelToken::default();
    cancel.cancel();
    assert!(allow_saved(&d.env(), &r, &id, &approved, &cancel).is_err());
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());

    // Auto-log was turned on and off again: each command is reviewed once more, but what was under way has ended.
    let cancel = CancelToken::default();
    let mut context = RequestContext::default();
    let _active = active(&r, &mut context, &id, &cancel).unwrap();
    r.set_approval_mode(ApprovalMode::AutoLog, true).unwrap();
    r.set_approval_mode(ApprovalMode::Ask, false).unwrap();
    assert_eq!(r.policy.lock().unwrap().approval_mode, ApprovalMode::Ask);
    let error = allow_saved(&d.env(), &r, &id, &approved, &cancel).unwrap_err();
    assert!(error.contains("AI access changed"), "{error}");
    assert!(r.policy.lock().unwrap().allowed_hosts.is_empty());
}

#[test]
fn the_answer_about_a_saved_host_never_contradicts_itself() {
    let details = "The user can allow it in the host's details in Lunport.";
    // Not usable: the client is told where the person can allow it, and why their choice was not saved when it was not.
    assert_eq!(saved_message(None, false, false, false), format!("Host saved. AI clients cannot use it yet. {details}"));
    let refused = saved_message(Some("AI access changed while the host was saved."), false, true, false);
    assert!(refused.starts_with("Host saved, but AI access could not be allowed: AI access changed while the host was saved. ") && refused.ends_with(details), "{refused}");

    // Usable: by the person's choice, through a Group, or because the host was allowed elsewhere meanwhile.
    assert_eq!(saved_message(None, true, true, false), "Host saved, and the user allowed AI clients to use it.");
    assert_eq!(saved_message(None, true, false, true), "Host saved. AI clients can use it through an allowed Group.");
    assert_eq!(saved_message(None, true, false, false), "Host saved. AI clients can use it.");
    // A Group came to allow the host while the person's own choice could not be saved: usable, and nothing asks for more.
    let both = saved_message(Some("Lunport could not save its AI access settings."), true, true, true);
    assert!(both.starts_with("Host saved. AI clients can use it through an allowed Group."), "{both}");
    assert!(!both.contains("can allow it") && both.contains("could not save its AI access settings."), "{both}");
}

#[test]
fn a_saved_host_is_not_called_usable_while_ai_access_is_off() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    let state = snapshot(&d);
    let host = repo::get_host(&state, &id).unwrap();
    let mut policy = r.policy.lock().unwrap().clone();
    assert!(usable(&policy, &state, &host));
    policy.enabled = false;
    assert!(!usable(&policy, &state, &host));
}

#[test]
fn changing_a_host_or_its_route_takes_an_answer_that_allows_ai_as_a_refusal() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    let before = host_of(&d, &id);
    let allowing = |_: &McpPendingRequest| ApprovalDecision::AllowWithAccess;
    let error = update(&d.env(), &r, &json!({"alias":"fixture-web","port":2200}), RequestContext::default(), &CancelToken::default(), &allowing).unwrap_err();
    assert_eq!(error, "Host update was denied.");
    assert_eq!(host_of(&d, &id).host.payload, before.host.payload);

    let error = set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &allowing).unwrap_err();
    assert!(error.contains("denied"), "{error}");
    assert_eq!(transport_of(&d, &id), None);

    // A route the person saved stays when its removal is answered that way.
    set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    let route = transport_of(&d, &id);
    assert!(route.is_some());
    let error = remove_transport(&d.env(), &r, &json!({"alias":"fixture-web","hostname":"192.0.2.8"}), RequestContext::default(), &CancelToken::default(), &allowing).unwrap_err();
    assert!(error.contains("denied"), "{error}");
    assert_eq!(transport_of(&d, &id), route);
}

// ---- update_host ----

/// A host the client may use: `fixture-web`, created through `create` with consent and then allowed individually.
fn created(d: &TestDevice, r: &McpRuntime) -> String {
    let value = create(&d.env(), r, &input(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    let id = value["host"]["id"].as_str().unwrap().to_string();
    r.policy.lock().unwrap().allowed_hosts.insert(id.clone());
    id
}

fn host_of(d: &TestDevice, id: &str) -> repo::HostView {
    repo::get_host(&snapshot(d), id).unwrap()
}

fn rows(q: &McpPendingRequest) -> Vec<(String, String)> {
    q.host_proposal.as_ref().unwrap().settings.clone()
}

fn last_outcome(r: &McpRuntime) -> String {
    r.recent.lock().unwrap().front().unwrap().outcome.clone()
}

#[test]
fn an_update_asks_shows_old_and_new_and_saves_only_on_consent() {
    for mode in [ApprovalMode::Ask, ApprovalMode::AutoLog] {
        let d = device();
        let r = runtime(mode);
        let id = created(&d, &r);
        let asked = AtomicUsize::new(0);
        let value = update(&d.env(), &r, &json!({"alias":"fixture-web","hostname":"192.0.2.8","port":22}), RequestContext::default(), &CancelToken::default(), &|q| {
            asked.fetch_add(1, Ordering::SeqCst);
            assert_eq!(q.host_proposal.as_ref().unwrap().kind, proposal_kinds::UPDATE_HOST);
            assert_eq!(q.host_id.as_deref(), Some(id.as_str()));
            let rows = rows(q);
            assert!(rows.contains(&("Hostname".into(), "fixture.invalid → 192.0.2.8".into())), "{rows:?}");
            assert!(rows.contains(&("Port".into(), "2222 → 22".into())), "{rows:?}");
            assert!(!rows.iter().any(|(label, _)| label == "Username"), "an unchanged field is not a row: {rows:?}");
            assert!(!rows.iter().any(|(label, _)| label == "Route"), "the route (its hops) did not change: {rows:?}");
            assert_eq!(host_of(&d, &id).effective_payload.hostname, "fixture.invalid", "nothing saved before consent");
            ApprovalDecision::Allow
        })
        .unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(value["host"]["hostname"], "192.0.2.8");
        assert_eq!(value["message"], "Host saved.");
        let host = host_of(&d, &id);
        assert_eq!((host.effective_payload.hostname.as_str(), host.effective_payload.port), ("192.0.2.8", 22));
        assert_eq!(last_outcome(&r), "host_updated");
        assert!(r.records_active.lock().unwrap().is_empty());
    }
}

/// Pins a server key at the host's address.
fn pin(d: &TestDevice, id: &str) {
    crate::sync::record_commands::edit_records(&d.env(), |state, now| {
        let host = repo::get_host(state, id).map_err(|e| AppError::Other(e.to_string()))?;
        let endpoint = repo::HostEndpoint { hostname: host.effective_payload.hostname.clone(), port: host.effective_payload.port };
        // A key whose fingerprint matches its blob, as the repository checks (the test key of the slot rules).
        let public = ssh_key::PublicKey::from_openssh(crate::sync::slot_rules::test_keys::PLAIN_PUBLIC).unwrap();
        let key = crate::sync::records_v3::StoredHostKey {
            algorithm: public.algorithm().as_str().into(),
            public_key: crate::sync::slot_rules::test_keys::PLAIN_PUBLIC.split_whitespace().nth(1).unwrap().into(),
            fingerprint: public.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
            pinned_at_ms: now,
            pinned_by_device_id: state.device_id.clone(),
        };
        repo::pin_host_key(state, id, &endpoint, None, key, now).map_err(|e| AppError::Other(e.to_string()))
    })
    .unwrap();
}

#[test]
fn an_update_of_a_pinned_address_says_the_key_will_be_verified_again() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    pin(&d, &id);
    assert!(host_of(&d, &id).host.payload.host_key.is_some(), "pinned");
    let value = update(&d.env(), &r, &json!({"alias":"fixture-web","hostname":"192.0.2.8"}), RequestContext::default(), &CancelToken::default(), &|q| {
        assert!(rows(q).contains(&("Server key".into(), "pinned → verified again at the next connection".into())), "{:?}", rows(q));
        ApprovalDecision::Allow
    })
    .unwrap();
    assert!(host_of(&d, &id).host.payload.host_key.is_none(), "the pin is gone with the address");
    assert!(value["message"].as_str().unwrap().contains("verify_host_key"), "{}", value["message"]);
}

#[test]
fn an_update_with_nothing_to_change_or_only_the_identifier_is_refused_without_a_window() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let _id = created(&d, &r);
    let never = |_: &McpPendingRequest| -> ApprovalDecision { panic!("no window") };
    assert_eq!(update(&d.env(), &r, &json!({"alias":"fixture-web"}), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), "Provide at least one setting to change.");
    assert_eq!(update(&d.env(), &r, &json!({"alias":"fixture-web","hostname":"fixture.invalid","tags":["fixture"]}), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), "Nothing would change.");
}

#[test]
fn an_update_needs_the_hosts_ai_permission_and_answers_as_get_host_does() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    r.policy.lock().unwrap().allowed_hosts.clear();
    let never = |_: &McpPendingRequest| -> ApprovalDecision { panic!("no window") };
    assert_eq!(update(&d.env(), &r, &json!({"alias":"fixture-web","port":22}), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), format!("host '{id}' is not allowed for AI access"));
    let unknown = repo::find_by_alias(&snapshot(&d), "nope").unwrap_err().to_string();
    assert_eq!(update(&d.env(), &r, &json!({"alias":"nope","port":22}), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), unknown);
    assert_eq!(host_of(&d, &id).effective_payload.port, 2222);
}

#[test]
fn an_inherited_field_becomes_the_hosts_own_when_the_client_changes_it() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let group_id = "0000000000000031";
    let id = "0000000000000041";
    crate::sync::record_commands::edit_records(&d.env(), |state, now| {
        let state = crate::sync::record_groups::create_group(state, group_id, HostScope::Local, serde_json::from_value(json!({"schema":1,"name":"Operations","defaults":{"port":2222}})).unwrap(), true, now).map_err(|e| AppError::Other(e.to_string()))?;
        let payload = serde_json::from_value(json!({"schema":3,"alias":"grouped","hostname":"g.invalid","user":"ops","auth":"password","group_id":group_id,"inherit":["port"]})).unwrap();
        repo::create_host(&state, id, HostScope::Local, payload, now).map_err(|e| AppError::Other(e.to_string()))
    })
    .unwrap();
    r.policy.lock().unwrap().allowed_hosts.insert(id.into());
    assert_eq!(host_of(&d, id).effective_payload.port, 2222, "inherited from the Group");
    update(&d.env(), &r, &json!({"alias":"grouped","port":2200}), RequestContext::default(), &CancelToken::default(), &|q| {
        assert!(rows(q).contains(&("Port".into(), "2222 (from Group Operations) → 2200".into())), "{:?}", rows(q));
        ApprovalDecision::Allow
    })
    .unwrap();
    let host = host_of(&d, id);
    assert_eq!(host.effective_payload.port, 2200);
    assert!(host.host.payload.inherit.is_empty(), "the port is the host's own now: {:?}", host.host.payload.inherit);
}

#[test]
fn a_denied_timed_out_or_cancelled_update_changes_nothing_and_is_audited() {
    for (decision, sentence) in [(ApprovalDecision::Deny, "Host update was denied."), (ApprovalDecision::TimedOut, "Host update approval timed out."), (ApprovalDecision::Cancel, "Host update was canceled.")] {
        let d = device();
        let r = runtime(ApprovalMode::Ask);
        let id = created(&d, &r);
        assert_eq!(update(&d.env(), &r, &json!({"alias":"fixture-web","hostname":"192.0.2.8"}), RequestContext::default(), &CancelToken::default(), &|_| decision).unwrap_err(), sentence);
        assert_eq!(host_of(&d, &id).effective_payload.hostname, "fixture.invalid");
        assert_eq!(last_outcome(&r), "host_update_not_completed");
        assert!(r.records_active.lock().unwrap().is_empty());
    }
}

#[test]
fn an_update_over_a_host_changed_meanwhile_is_refused() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    let error = update(&d.env(), &r, &json!({"alias":"fixture-web","hostname":"192.0.2.8"}), RequestContext::default(), &CancelToken::default(), &|_| {
        crate::sync::record_commands::edit_records(&d.env(), |state, now| {
            let host = repo::get_host(state, &id).map_err(|e| AppError::Other(e.to_string()))?;
            let mut payload = host.host.payload.clone();
            payload.hostname = "other.invalid".into();
            repo::update_host(state, &id, &host.revision, payload, now).map_err(|e| AppError::Other(e.to_string()))
        })
        .unwrap();
        ApprovalDecision::Allow
    })
    .unwrap_err();
    assert_eq!(error, "The host changed while the request was open; read it again and retry.");
    assert_eq!(host_of(&d, &id).effective_payload.hostname, "other.invalid", "the other change stands");
}

#[test]
fn an_update_rejects_private_data_group_moves_and_a_loop_through_itself() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    let never = |_: &McpPendingRequest| -> ApprovalDecision { panic!("no window") };
    for input in [json!({"alias":"fixture-web","password":"x"}), json!({"alias":"fixture-web","group_id":"0000000000000031"}), json!({"alias":"fixture-web","host_key":{}})] {
        let error = update(&d.env(), &r, &input, RequestContext::default(), &CancelToken::default(), &never).unwrap_err();
        assert!(error.starts_with("Provide public connection settings only."), "{input}: {error}");
    }
    assert!(update(&d.env(), &r, &json!({"alias":"fixture-web","jump":[id]}), RequestContext::default(), &CancelToken::default(), &never).is_err());
    assert_eq!(host_of(&d, &id).effective_payload.hostname, "fixture.invalid");
}

// ---- set_transport / remove_transport ----

fn transport_of(d: &TestDevice, id: &str) -> Option<crate::sync::transports::HostTransport> {
    crate::sync::transports::get(&snapshot(d), id)
}

fn pam_transport() -> Value {
    json!({"alias":"fixture-web","project":"acme-prod-123456","zone":"asia-east1-b","instance":"jumpbox","account":"frank@example.com","os_login":false,"pam":{"entitlements":["prod-operate","prod-admin"]}})
}

fn never(_: &McpPendingRequest) -> ApprovalDecision {
    panic!("no window")
}

const EC2: &str = "i-0123456789abcdef0.ap-northeast-1.123456789012.ssm.invalid";

fn aws_input(alias: &str) -> Value {
    json!({"alias":alias,"aws_ssm":{"account_id":"123456789012","region":"ap-northeast-1","instance":"i-0123456789abcdef0","profile":crate::aws::tests::PROFILE}})
}

fn bound() -> Option<String> {
    crate::aws::bound_profile("123456789012", "ap-northeast-1", "i-0123456789abcdef0").ok()
}

/// A device with the host `web-1`, which the client may use, on AWS Session Manager.
fn aws_device() -> (TestDevice, McpRuntime, &'static str) {
    use crate::sync::transports::tests::{ssm, ssm_host};
    let id = "0000000000000001";
    let d = device_with(|state| {
        let next = repo::create_host(&state, id, HostScope::Local, ssm_host(), 1).unwrap();
        transports::set(&next, id, None, Some(ssm(id)), 2).unwrap()
    });
    (d, runtime(ApprovalMode::AutoLog), id)
}

#[test]
fn aws_ssm_metadata_and_changes_need_ai_access_and_the_right_tool_input() {
    use crate::sync::transports::tests::ssm;
    let (d, r, id) = aws_device();
    let mut input = pam_transport();
    input["alias"] = json!("web-1");
    let rejected = |input: &Value| set_transport(&d.env(), &r, input, RequestContext::default(), &CancelToken::default(), &never).unwrap_err();
    let removed = |input: Value| remove_transport(&d.env(), &r, &input, RequestContext::default(), &CancelToken::default(), &never).unwrap_err();
    assert_ne!(rejected(&input), OTHER_ROUTE, "access is checked before revealing route information");
    let check = |alias| records::authorize_route(&r.policy.lock().unwrap(), &snapshot(&d), alias);
    for alias in [id, "web-1"] {
        let error = check(alias).unwrap_err();
        assert_eq!(error, "MCP request was denied by host policy");
    }
    r.policy.lock().unwrap().allowed_hosts.insert(id.into());
    check("web-1").unwrap();
    check(id).unwrap();
    let metadata = records::metadata(&snapshot(&d), &host_of(&d, id)).unwrap();
    assert_eq!(metadata["transport"], json!({"type":"aws_ssm","account_id":"123456789012","region":"ap-northeast-1","instance":"i-0123456789abcdef0"}));
    assert_eq!(rejected(&input), OTHER_ROUTE);
    input["aws_ssm"] = aws_input("web-1")["aws_ssm"].clone();
    assert_eq!(rejected(&input), AWS_ONLY);
    let mut keys = aws_input("web-1");
    keys["aws_ssm"]["secret_access_key"] = json!("synthetic");
    assert_eq!(rejected(&keys), TRANSPORT_ONLY);
    assert_eq!(removed(json!({"alias":"web-1"})), AWS_ADDRESS);
    assert!(removed(json!({"alias":"web-1","hostname":EC2})).contains("matching AWS Session Manager route"));
    let changed = update(&d.env(), &r, &json!({"alias":"web-1", "hostname":"other.invalid"}), RequestContext::default(), &CancelToken::default(), &never);
    assert!(changed.is_err());
    assert_eq!(transport_of(&d, id), Some(ssm(id)));
}

#[test]
fn an_aws_host_is_created_with_its_route_and_profile_only_on_consent() {
    let _root = crate::aws::tests::DataRoot::new();
    let _aws = crate::aws::tests::Fixture::new();
    let d = device();
    let r = runtime(ApprovalMode::AutoLog);
    let ask = |input: &Value, approve: &(dyn Fn(&McpPendingRequest) -> ApprovalDecision + Sync)| create(&d.env(), &r, input, RequestContext::default(), &CancelToken::default(), approve);
    let mut both = aws_input("web-1");
    both["hostname"] = json!("fixture.invalid");
    for input in [both, json!({"alias":"web-1"})] {
        assert_eq!(ask(&input, &never).unwrap_err(), "Provide either hostname or aws_ssm.");
    }
    let mut wrong = aws_input("web-1");
    wrong["aws_ssm"]["instance"] = json!("web-1");
    assert_eq!(ask(&wrong, &never).unwrap_err(), "Enter an EC2 instance ID starting with i-.");
    let shown = |q: &McpPendingRequest| {
        assert_eq!(q.hostname.as_deref(), Some(EC2));
        let rows = rows(q);
        for (label, value) in [("AWS account", "123456789012"), ("Region", "ap-northeast-1"), ("Instance", "i-0123456789abcdef0"), (AWS_PROFILE, crate::aws::tests::PROFILE)] {
            assert!(rows.contains(&(label.into(), value.into())), "{label} in {rows:?}");
        }
        assert!(rows.iter().any(|(label, _)| label == "Library format"), "{rows:?}");
        assert_eq!(bound(), None, "nothing saved before consent");
    };
    ask(&aws_input("web-1"), &|q| {
        shown(q);
        ApprovalDecision::Deny
    })
    .unwrap_err();
    assert!(repo::list_hosts(&snapshot(&d)).unwrap().is_empty());
    assert_eq!(bound(), None);
    let value = ask(&aws_input("web-1"), &|q| {
        shown(q);
        ApprovalDecision::Allow
    })
    .unwrap();
    assert_eq!(value["host"]["transport"]["type"], "aws_ssm");
    assert_eq!(value["ai_access_allowed"], false);
    assert_eq!(bound().as_deref(), Some(crate::aws::tests::PROFILE));
    // The next host on the instance keeps the profile without naming it.
    let mut again = aws_input("web-2");
    again["aws_ssm"].as_object_mut().unwrap().remove("profile");
    ask(&again, &|q| {
        let rows = rows(q);
        assert!(rows.contains(&(AWS_PROFILE.into(), crate::aws::tests::PROFILE.into())), "{rows:?}");
        assert!(!rows.iter().any(|(label, _)| label == "Library format"), "{rows:?}");
        ApprovalDecision::Allow
    })
    .unwrap();
}

#[test]
fn a_profile_of_another_aws_account_saves_nothing() {
    let _root = crate::aws::tests::DataRoot::new();
    let _aws = crate::aws::tests::Fixture::new();
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let mut input = aws_input("web-1");
    input["aws_ssm"]["account_id"] = json!("210987654321");
    let error = create(&d.env(), &r, &input, RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap_err();
    assert_eq!(error, "The AWS profile belongs to another AWS account.");
    assert!(repo::list_hosts(&snapshot(&d)).unwrap().is_empty());
    assert!(crate::aws::bound_profile("210987654321", "ap-northeast-1", "i-0123456789abcdef0").is_err());
}

#[test]
fn an_aws_host_without_a_named_profile_takes_the_accounts_only_sso_profile() {
    let _root = crate::aws::tests::DataRoot::new();
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let mut input = aws_input("web-1");
    input["aws_ssm"].as_object_mut().unwrap().remove("profile");
    let shown = |expected: &str| {
        create(&d.env(), &r, &input, RequestContext::default(), &CancelToken::default(), &|q| {
            assert!(rows(q).contains(&(AWS_PROFILE.into(), expected.into())), "{:?}", rows(q));
            ApprovalDecision::Deny
        })
        .unwrap_err()
    };
    shown("None yet; choose one in the host editor before connecting");
    let name = crate::aws::tests::enroll("123456789012", "ReadOnly");
    shown(&name);
    crate::aws::tests::enroll("123456789012", "Operations");
    let value = create(&d.env(), &r, &input, RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    assert!(value["message"].as_str().unwrap().contains("no AWS profile for the instance yet"), "{value}");
}

#[test]
fn a_host_moves_to_aws_and_back_with_its_address_and_server_key() {
    let _root = crate::aws::tests::DataRoot::new();
    let _aws = crate::aws::tests::Fixture::new();
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    // From an IAP route, whose fields go.
    set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    pin(&d, &id);
    let value = set_transport(&d.env(), &r, &aws_input("fixture-web"), RequestContext::default(), &CancelToken::default(), &|q| {
        let rows = rows(q);
        for row in [("Project", "acme-prod-123456 → none"), ("Instance", "jumpbox → i-0123456789abcdef0"), ("Server key", PIN_CLEARED)] {
            assert!(rows.contains(&(row.0.into(), row.1.into())), "{row:?} in {rows:?}");
        }
        assert!(rows.contains(&("Hostname".into(), format!("fixture.invalid → {EC2}"))), "{rows:?}");
        ApprovalDecision::Allow
    })
    .unwrap();
    assert_eq!(value["message"], "Transport saved.");
    let host = host_of(&d, &id);
    assert_eq!((host.host.payload.hostname.as_str(), host.host.payload.host_key.is_none()), (EC2, true));
    assert_eq!(bound().as_deref(), Some(crate::aws::tests::PROFILE));
    assert_eq!(set_transport(&d.env(), &r, &aws_input("fixture-web"), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), "Nothing would change.");

    // Only this computer's profile changes: the shared host stays as it is.
    crate::aws::bind("123456789012", "ap-northeast-1", "i-0123456789abcdef0", "fixture-old").unwrap();
    set_transport(&d.env(), &r, &aws_input("fixture-web"), RequestContext::default(), &CancelToken::default(), &|q| {
        assert_eq!(rows(q), [(AWS_PROFILE.to_string(), format!("fixture-old → {}", crate::aws::tests::PROFILE))]);
        ApprovalDecision::Allow
    })
    .unwrap();
    assert_eq!(host_of(&d, &id).revision, host.revision);
    assert_eq!(bound().as_deref(), Some(crate::aws::tests::PROFILE));

    let back = json!({"alias":"fixture-web","hostname":"192.0.2.8"});
    remove_transport(&d.env(), &r, &back, RequestContext::default(), &CancelToken::default(), &|q| {
        assert_eq!(q.hostname.as_deref(), Some("192.0.2.8"));
        assert!(rows(q).contains(&("Hostname".into(), format!("{EC2} → 192.0.2.8"))), "{:?}", rows(q));
        ApprovalDecision::Allow
    })
    .unwrap();
    assert_eq!(host_of(&d, &id).effective_payload.hostname, "192.0.2.8");
    assert_eq!(transport_of(&d, &id), None);
}

#[test]
fn a_move_to_aws_over_a_host_changed_meanwhile_is_refused() {
    let _root = crate::aws::tests::DataRoot::new();
    let _aws = crate::aws::tests::Fixture::new();
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    let error = set_transport(&d.env(), &r, &aws_input("fixture-web"), RequestContext::default(), &CancelToken::default(), &|_| {
        crate::sync::record_commands::edit_records(&d.env(), |state, now| {
            let host = repo::get_host(state, &id).map_err(|e| AppError::Other(e.to_string()))?;
            let payload = HostPayload { user: "deploy".into(), ..host.host.payload.clone() };
            repo::update_host(state, &id, &host.revision, payload, now).map_err(|e| AppError::Other(e.to_string()))
        })
        .unwrap();
        ApprovalDecision::Allow
    })
    .unwrap_err();
    assert_eq!(error, HOST_CHANGED);
    assert_eq!(transport_of(&d, &id), None);
    assert_eq!(bound(), None);
}

/// The transport as saved, for the assertions.
fn kind_of(transport: &crate::sync::transports::HostTransport) -> (String, String, String, Option<String>, bool, Option<crate::sync::transports::PamCheck>) {
    let crate::sync::transports::TransportKind::GcpIap { project, zone, instance, account, os_login, pam, .. } = &transport.kind else { panic!("expected a Google Cloud IAP route") };
    (project.clone(), zone.clone(), instance.clone(), account.clone(), *os_login, pam.clone())
}

#[test]
fn a_new_transport_needs_its_place_and_shows_every_field() {
    for mode in [ApprovalMode::Ask, ApprovalMode::AutoLog] {
        let d = device();
        let r = runtime(mode);
        let id = created(&d, &r);
        assert_eq!(
            set_transport(&d.env(), &r, &json!({"alias":"fixture-web","pam":{"entitlements":["prod-operate"]}}), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(),
            "Provide the project, zone and instance of a new transport."
        );
        let asked = AtomicUsize::new(0);
        let value = set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|q| {
            asked.fetch_add(1, Ordering::SeqCst);
            assert_eq!(q.host_proposal.as_ref().unwrap().kind, proposal_kinds::SET_TRANSPORT);
            let rows = rows(q);
            for row in [("Project", "acme-prod-123456"), ("OS Login", "off"), ("PAM entitlements", "prod-operate, prod-admin"), ("Grant duration", "30 min"), ("Account", "frank@example.com")] {
                assert!(rows.contains(&(row.0.into(), row.1.into())), "{row:?} in {rows:?}");
            }
            assert!(transport_of(&d, &id).is_none(), "nothing saved before consent");
            ApprovalDecision::Allow
        })
        .unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        let (project, zone, instance, account, os_login, pam) = kind_of(&transport_of(&d, &id).expect("saved"));
        assert_eq!((project.as_str(), zone.as_str(), instance.as_str(), account.as_deref(), os_login), ("acme-prod-123456", "asia-east1-b", "jumpbox", Some("frank@example.com"), false));
        let pam = pam.unwrap();
        assert_eq!((pam.entitlements.clone(), pam.location.as_str(), pam.duration_secs, pam.justification), (vec!["prod-operate".to_string(), "prod-admin".to_string()], "global", 1800, None));
        assert_eq!(value["host"]["transport"]["project"], "acme-prod-123456");
        assert_eq!(value["message"], "Transport saved.");
        assert_eq!(last_outcome(&r), "transport_set");
        assert!(r.records_active.lock().unwrap().is_empty());
    }
}

#[test]
fn a_transport_change_keeps_what_was_not_sent_and_shows_old_to_new() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    crate::sync::record_commands::edit_records(&d.env(), |state, now| {
        crate::sync::transports::remember_grant_request(state, &id, "restart app-api", 1800, now).map_err(|e| AppError::Other(e.to_string()))
    })
    .unwrap();
    set_transport(&d.env(), &r, &json!({"alias":"fixture-web","pam":{"entitlements":["prod-admin"],"duration_minutes":45}}), RequestContext::default(), &CancelToken::default(), &|q| {
        let rows = rows(q);
        assert!(rows.contains(&("PAM entitlements".into(), "prod-operate, prod-admin → prod-admin".into())), "{rows:?}");
        assert!(rows.contains(&("Grant duration".into(), "30 min → 45 min".into())), "{rows:?}");
        assert!(!rows.iter().any(|(label, _)| label == "Instance"), "unchanged fields are not rows: {rows:?}");
        ApprovalDecision::Allow
    })
    .unwrap();
    let (_, _, instance, _, _, pam) = kind_of(&transport_of(&d, &id).unwrap());
    let pam = pam.unwrap();
    assert_eq!((instance.as_str(), pam.entitlements.clone(), pam.duration_secs, pam.justification.as_deref()), ("jumpbox", vec!["prod-admin".to_string()], 2700, None));
    // What the person last asked for is device memory beside the route, not part of it: the AI's edit leaves it be.
    assert_eq!(crate::sync::transports::grant_memory(&snapshot(&d), &id), Some(crate::sync::transports::GrantMemory { justification: "restart app-api".into(), duration_secs: 1800 }));
    set_transport(&d.env(), &r, &json!({"alias":"fixture-web","pam":null}), RequestContext::default(), &CancelToken::default(), &|q| {
        assert!(rows(q).contains(&("PAM entitlements".into(), "prod-admin → none".into())), "{:?}", rows(q));
        ApprovalDecision::Allow
    })
    .unwrap();
    assert!(kind_of(&transport_of(&d, &id).unwrap()).5.is_none(), "the check is gone");
}

/// A route an earlier release saved holds the justification last sent with a request. The AI's edit of its PAM check keeps it, as it
/// keeps every field it was not given (the justification is the person's).
#[test]
fn a_transport_change_keeps_a_justification_an_earlier_release_stored_in_the_route() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    crate::sync::record_commands::edit_records(&d.env(), |state, now| {
        let current = crate::sync::transports::get(state, &id).unwrap();
        let mut earlier = current.clone();
        let crate::sync::transports::TransportKind::GcpIap { pam: Some(pam), .. } = &mut earlier.kind else { unreachable!("a PAM check") };
        pam.justification = Some("restart app-api".into());
        crate::sync::transports::set(state, &id, Some(&current), Some(earlier), now).map_err(|e| AppError::Other(e.to_string()))
    })
    .unwrap();
    set_transport(&d.env(), &r, &json!({"alias":"fixture-web","pam":{"entitlements":["prod-admin"]}}), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    let pam = kind_of(&transport_of(&d, &id).unwrap()).5.unwrap();
    assert_eq!((pam.entitlements.clone(), pam.justification.as_deref()), (vec!["prod-admin".to_string()], Some("restart app-api")));
}

#[test]
fn a_transport_that_would_not_change_or_fails_the_editors_rules_gets_no_window() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let _id = created(&d, &r);
    set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    assert_eq!(set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), "Nothing would change.");
    assert_eq!(set_transport(&d.env(), &r, &json!({"alias":"fixture-web","zone":"Asia East"}), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), "Enter the zone of the instance.");
    assert_eq!(set_transport(&d.env(), &r, &json!({"alias":"fixture-web","pam":{"entitlements":[]}}), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), "Enter at least one PAM entitlement.");
}

#[test]
fn removing_a_transport_asks_and_restores_the_saved_address() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    assert_eq!(remove_transport(&d.env(), &r, &json!({"alias":"fixture-web"}), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), "This host has no transport.");
    set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    let value = remove_transport(&d.env(), &r, &json!({"alias":"fixture-web"}), RequestContext::default(), &CancelToken::default(), &|q| {
        assert_eq!(q.host_proposal.as_ref().unwrap().kind, proposal_kinds::REMOVE_TRANSPORT);
        assert!(rows(q).contains(&("Instance".into(), "jumpbox".into())), "{:?}", rows(q));
        assert!(transport_of(&d, &id).is_some(), "still there before consent");
        ApprovalDecision::Allow
    })
    .unwrap();
    assert!(transport_of(&d, &id).is_none());
    assert_eq!(value["message"], "Transport removed; the host is reached at its saved address.");
    assert_eq!(value["host"]["transport"], Value::Null);
    assert_eq!(last_outcome(&r), "transport_removed");
    set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    assert_eq!(remove_transport(&d.env(), &r, &json!({"alias":"fixture-web"}), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Deny).unwrap_err(), "Transport removal was denied.");
    assert!(transport_of(&d, &id).is_some());
    assert_eq!(last_outcome(&r), "transport_not_removed");
}

#[test]
fn a_transport_changed_meanwhile_is_refused() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    let error = set_transport(&d.env(), &r, &json!({"alias":"fixture-web","instance":"jumpbox-2"}), RequestContext::default(), &CancelToken::default(), &|_| {
        crate::sync::record_commands::edit_records(&d.env(), |state, now| {
            let current = crate::sync::transports::get(state, &id).unwrap();
            let mut other = current.clone();
            let crate::sync::transports::TransportKind::GcpIap { zone, .. } = &mut other.kind else { panic!("expected a Google Cloud IAP route") };
            *zone = "asia-east1-c".into();
            crate::sync::transports::set(state, &id, Some(&current), Some(other), now).map_err(|e| AppError::Other(e.to_string()))
        })
        .unwrap();
        ApprovalDecision::Allow
    })
    .unwrap_err();
    assert_eq!(error, "The transport changed while the request was open; read it again and retry.");
    assert_eq!(kind_of(&transport_of(&d, &id).unwrap()).1, "asia-east1-c", "the other change stands");
}

/// A library that uses central sync holds its routes and tunnels in one record: a route that
/// would not fit is refused with the sentence, before any window.
#[test]
fn set_transport_refuses_a_route_that_does_not_fit() {
    use crate::sync::transports::{
        tests::{filled_past_the_limit_with_tunnels, in_central_mode},
        NO_ROOM,
    };
    let d = device_with(|state| filled_past_the_limit_with_tunnels(in_central_mode(state)));
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    let audited = r.recent.lock().unwrap().len();
    assert_eq!(set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), NO_ROOM);
    assert_eq!(r.recent.lock().unwrap().len(), audited, "nothing to audit: no window opened");
    assert!(transport_of(&d, &id).is_none());
}

/// A library whose writes are paused refuses a route edit in the sentence the host editor shows for it, whether the pause is there
/// before the window opens or begins while it is open.
#[test]
fn transport_tools_in_a_paused_library_say_sync_is_paused() {
    const PAUSED: &str = "Sync changes are paused while account data is reviewed.";
    let d = device_with(crate::sync::transports::tests::in_central_mode);
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    let pause = || {
        record_runtime::mutate_records(&d.env(), |state| {
            let mut next = state.clone();
            next.shared_writes_blocked = true;
            Ok(next)
        })
        .unwrap();
    };
    let zone = json!({"alias":"fixture-web","zone":"asia-east1-c"});
    // The pause begins after the person has seen the proposal: the save refuses it.
    let error = set_transport(&d.env(), &r, &zone, RequestContext::default(), &CancelToken::default(), &|_| {
        pause();
        ApprovalDecision::Allow
    })
    .unwrap_err();
    assert_eq!(error, PAUSED);
    assert_eq!(last_outcome(&r), "transport_not_set");
    // Already paused: refused before any window.
    assert_eq!(set_transport(&d.env(), &r, &zone, RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), PAUSED);
    assert_eq!(remove_transport(&d.env(), &r, &json!({"alias":"fixture-web"}), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), PAUSED);
    assert_eq!(kind_of(&transport_of(&d, &id).unwrap()).1, "asia-east1-b", "the route stays as it was");
}

#[test]
fn transport_tools_need_the_hosts_ai_permission() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    r.policy.lock().unwrap().allowed_hosts.clear();
    let sentence = format!("host '{id}' is not allowed for AI access");
    assert_eq!(set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), sentence);
    assert_eq!(remove_transport(&d.env(), &r, &json!({"alias":"fixture-web"}), RequestContext::default(), &CancelToken::default(), &never).unwrap_err(), sentence);
    assert!(transport_of(&d, &id).is_none());
}

/// A host whose Group inheritance is broken is not edited by any of the tools: the refusal is `metadata`'s, before any window, and
/// the audit cannot contradict a save that happened.
#[test]
fn tools_refuse_a_host_whose_group_needs_review_before_the_window() {
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let group_id = "0000000000000031";
    let id = "0000000000000041";
    crate::sync::record_commands::edit_records(&d.env(), |state, now| {
        let state = crate::sync::record_groups::create_group(state, group_id, HostScope::Local, serde_json::from_value(json!({"schema":1,"name":"Operations","defaults":{"port":2222}})).unwrap(), true, now).map_err(|e| AppError::Other(e.to_string()))?;
        let payload = serde_json::from_value(json!({"schema":3,"alias":"grouped","hostname":"g.invalid","user":"ops","auth":"password","group_id":group_id,"inherit":["port"]})).unwrap();
        repo::create_host(&state, id, HostScope::Local, payload, now).map_err(|e| AppError::Other(e.to_string()))
    })
    .unwrap();
    r.policy.lock().unwrap().allowed_hosts.insert(id.into());
    set_transport(&d.env(), &r, &json!({"alias":"grouped","project":"acme-prod-123456","zone":"asia-east1-b","instance":"jumpbox"}), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    // The Group the host inherits from goes away under it: the host needs review.
    crate::sync::record_commands::edit_records(&d.env(), |state, _now| {
        let mut next = state.clone();
        let row = next.local.hosts.values_mut().find(|row| row.record.id == id).expect("the host");
        row.record.payload["group_id"] = json!("0000000000000099");
        Ok(next)
    })
    .unwrap();
    assert!(host_of(&d, id).group_error.is_some(), "needs review");
    let before = r.recent.lock().unwrap().len();
    for result in [
        update(&d.env(), &r, &json!({"alias":"grouped","hostname":"h.invalid"}), RequestContext::default(), &CancelToken::default(), &never),
        set_transport(&d.env(), &r, &json!({"alias":"grouped","instance":"jumpbox-2"}), RequestContext::default(), &CancelToken::default(), &never),
        remove_transport(&d.env(), &r, &json!({"alias":"grouped"}), RequestContext::default(), &CancelToken::default(), &never),
    ] {
        assert_eq!(result.unwrap_err(), "Host Group inheritance needs review.");
    }
    assert_eq!(r.recent.lock().unwrap().len(), before, "nothing to audit: no window opened");
    assert!(transport_of(&d, id).is_some(), "the transport is as it was");
}

#[test]
fn a_denied_timed_out_or_cancelled_transport_change_changes_nothing_and_is_audited() {
    for (decision, sentence) in [(ApprovalDecision::Deny, "Transport change was denied."), (ApprovalDecision::TimedOut, "Transport change approval timed out."), (ApprovalDecision::Cancel, "Transport change was canceled.")] {
        let d = device();
        let r = runtime(ApprovalMode::AutoLog);
        let id = created(&d, &r);
        assert_eq!(set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| decision).unwrap_err(), sentence);
        assert!(transport_of(&d, &id).is_none());
        assert_eq!(last_outcome(&r), "transport_not_set");
        assert!(r.records_active.lock().unwrap().is_empty());
    }
}

/// What the AI activity page reads of a proposal: how the person reviewed it in the approval window, and what stopped it when it was
/// not saved, apart from an error.
/// A client that names a host by its ID gets entries that name the host by its alias, as the AI activity page shows them.
#[test]
fn entries_name_the_host_by_its_alias_when_the_client_names_it_by_its_id() {
    let named = |r: &McpRuntime| {
        let entry = r.recent.lock().unwrap().front().unwrap().clone();
        (entry.outcome, entry.alias)
    };
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    update(&d.env(), &r, &json!({"alias": id, "port": 22}), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    assert_eq!(named(&r), ("host_updated".to_string(), "fixture-web".to_string()));
    let mut transport = pam_transport();
    transport["alias"] = json!(id);
    set_transport(&d.env(), &r, &transport, RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    assert_eq!(named(&r), ("transport_set".to_string(), "fixture-web".to_string()));
    remove_transport(&d.env(), &r, &json!({"alias": id}), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Deny).unwrap_err();
    assert_eq!(named(&r), ("transport_not_removed".to_string(), "fixture-web".to_string()));

    let r = runtime(ApprovalMode::Ask);
    r.policy.lock().unwrap().allowed_hosts.insert("id-web".into());
    let directory = FakeDirectory::new().with_host("web", AuthMethod::Password);
    let trust = FakeConfirmer::deciding(vec![Decision::Trust]);
    let connector = Connector {
        grants: crate::session::grants::GrantGates::for_tests(),
        directory: &directory,
        engine: &FakeEngine::new(),
        confirmer: &trust,
        keys: &FakeKeys::new(),
        keychain: &MemKeychain::default(),
    };
    verify(&r, &connector, "id-web", RequestContext::default(), &CancelToken::default(), &FakeOwner::default(), &ensure_allowed).unwrap();
    assert_eq!(named(&r), ("host_key_verified".to_string(), "web".to_string()));
}

#[test]
fn proposals_record_their_review_and_stop_apart_from_errors() {
    use crate::mcp::{McpReview, McpStopKind, McpWindow};
    let last = |r: &McpRuntime| r.recent.lock().unwrap().front().unwrap().clone();
    let stop_of = |entry: &McpAuditEntry| entry.stop.as_ref().map(|stop| (stop.kind, stop.window));
    for (decision, review, stop) in [
        (ApprovalDecision::Deny, Some(McpReview::Refused), Some((McpStopKind::Refused, Some(McpWindow::Approval)))),
        (ApprovalDecision::TimedOut, Some(McpReview::NoAnswer), Some((McpStopKind::NoAnswer, Some(McpWindow::Approval)))),
        (ApprovalDecision::Cancel, None, Some((McpStopKind::Canceled, Some(McpWindow::Approval)))),
        (ApprovalDecision::Allow, Some(McpReview::Approved), None),
    ] {
        let d = device();
        let r = runtime(ApprovalMode::Ask);
        let _ = create(&d.env(), &r, &input(), RequestContext::default(), &CancelToken::default(), &|_| decision);
        let entry = last(&r);
        assert_eq!(entry.review, review, "{decision:?}");
        assert_eq!(stop_of(&entry), stop, "{decision:?}");
    }

    // Allowed, then a conflicting host is saved while the window was open: an error, with its reason.
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let error = create(&d.env(), &r, &input(), RequestContext::default(), &CancelToken::default(), &|_| {
        crate::sync::record_commands::edit_records(&d.env(), |s, now| {
            repo::create_host(s, "0000000000000001", HostScope::Local, payload(&input()).unwrap().0, now).map_err(|e| AppError::Other(e.to_string()))
        })
        .unwrap();
        ApprovalDecision::Allow
    })
    .unwrap_err();
    let entry = last(&r);
    assert_eq!(entry.review, Some(McpReview::Approved));
    assert_eq!(stop_of(&entry), Some((McpStopKind::Error, None)));
    assert_eq!(entry.stop.and_then(|stop| stop.reason), Some(crate::mcp::activity::reason_text(&error)));

    // Allowed, then AI access is turned off before the save, while no token is cancelled yet: withdrawn, not an error.
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    create(&d.env(), &r, &input(), RequestContext::default(), &CancelToken::default(), &|_| {
        r.policy.lock().unwrap().enabled = false;
        ApprovalDecision::Allow
    })
    .unwrap_err();
    let entry = last(&r);
    assert_eq!(entry.review, Some(McpReview::Approved));
    assert_eq!(stop_of(&entry), Some((McpStopKind::Canceled, None)));

    // update_host and set_transport: a refusal is the person's, in the approval window.
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    update(&d.env(), &r, &json!({"alias":"fixture-web","hostname":"192.0.2.8"}), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Deny).unwrap_err();
    assert_eq!(last(&r).review, Some(McpReview::Refused));
    assert_eq!(stop_of(&last(&r)), Some((McpStopKind::Refused, Some(McpWindow::Approval))));
    set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Deny).unwrap_err();
    assert_eq!(stop_of(&last(&r)), Some((McpStopKind::Refused, Some(McpWindow::Approval))));

    // An update over a host changed while the window was open: an error, with its reason.
    update(&d.env(), &r, &json!({"alias":"fixture-web","hostname":"192.0.2.8"}), RequestContext::default(), &CancelToken::default(), &|_| {
        crate::sync::record_commands::edit_records(&d.env(), |state, now| {
            let host = repo::get_host(state, &id).map_err(|e| AppError::Other(e.to_string()))?;
            let mut payload = host.host.payload.clone();
            payload.hostname = "other.invalid".into();
            repo::update_host(state, &id, &host.revision, payload, now).map_err(|e| AppError::Other(e.to_string()))
        })
        .unwrap();
        ApprovalDecision::Allow
    })
    .unwrap_err();
    let entry = last(&r);
    assert_eq!(entry.review, Some(McpReview::Approved));
    assert_eq!(stop_of(&entry), Some((McpStopKind::Error, None)));
    assert_eq!(entry.stop.and_then(|stop| stop.reason).as_deref(), Some("The host changed while the request was open; read it again and retry."));
}

/// A route names the profile its account is in: the window shows both, the host's details carry the name, and nothing the folder.
#[test]
fn a_transport_can_name_a_google_cloud_profile_of_this_computer() {
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join("acme-gcloud");
    std::fs::create_dir(&folder).unwrap();
    let profiles = crate::gcp::profiles::Profiles::at(root.path().join("default"), None, Some(&root.path().join("data")));
    profiles.save("acme", &folder, false).unwrap();
    profiles.stand_in();
    let d = device();
    let r = runtime(ApprovalMode::Ask);
    let id = created(&d, &r);
    set_transport(&d.env(), &r, &pam_transport(), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    let google = || transport_of(&d, &id).unwrap().kind.google().unwrap();
    assert_eq!(google(), crate::gcp::GoogleIdentity::new(None, Some("frank@example.com")));

    let to = |profile: Value| json!({"alias": "fixture-web", "google_cloud_profile": profile});
    let error = set_transport(&d.env(), &r, &to(json!("other")), RequestContext::default(), &CancelToken::default(), &never).unwrap_err();
    assert!(error.contains("“other” is not set up on this computer") && !error.contains("acme"), "{error}");
    assert!(error.contains("set_google_cloud_profile"), "the client can propose it: {error}");
    let account = ("Account".to_string(), "frank@example.com → frank@example.com (profile “acme”)".to_string());
    let format = ("Library format".to_string(), "Upgraded; older versions of Lunport cannot open this library afterwards".to_string());
    let value = set_transport(&d.env(), &r, &to(json!("acme")), RequestContext::default(), &CancelToken::default(), &|q| {
        assert_eq!(rows(q), vec![account.clone(), format.clone()], "the first record with a named profile says what it costs");
        ApprovalDecision::Allow
    })
    .unwrap();
    assert_eq!(google(), crate::gcp::GoogleIdentity::new(Some("acme"), Some("frank@example.com")));
    let shown = format!("{value} {}", crate::mcp::records::transport_view(&transport_of(&d, &id).unwrap()));
    assert!(shown.contains("\"google_cloud_profile\":\"acme\"") && !shown.contains(root.path().to_str().unwrap()), "{shown}");
    set_transport(&d.env(), &r, &to(Value::Null), RequestContext::default(), &CancelToken::default(), &|_| ApprovalDecision::Allow).unwrap();
    assert_eq!(google().profile, None, "null is the default profile");
    set_transport(&d.env(), &r, &to(json!("acme")), RequestContext::default(), &CancelToken::default(), &|q| {
        assert_eq!(rows(q), vec![account.clone()], "the library is upgraded once");
        ApprovalDecision::Allow
    })
    .unwrap();
}
