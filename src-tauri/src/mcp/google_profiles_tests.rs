use std::sync::atomic::AtomicUsize;

use super::*;
use crate::gcp::profiles::tests::{Computer, OPS};
use crate::mcp::{ApprovalMode, McpPolicy, McpReview, McpStopKind};
use crate::sync::pam_records::{self, PamScope};
use crate::sync::testkit::{TestClock, TestDevice, RELAY_URL};

fn device() -> TestDevice {
    let d = TestDevice::new("google-profiles", &TestClock::new());
    let record_runtime::StartupProbe::Records { mut state, .. } = record_runtime::probe_startup(&d.env().state_path, "google-profiles") else {
        panic!("fresh records")
    };
    state.relay_url = RELAY_URL.into();
    record_runtime::activate_probe(&mut d.runtime.core.lock().unwrap(), record_runtime::StartupProbe::Records { state, fresh: false }).unwrap();
    d
}

fn runtime(mode: ApprovalMode) -> McpRuntime {
    let r = McpRuntime::default();
    *r.policy.lock().unwrap() = McpPolicy { enabled: true, approval_mode: mode, ..Default::default() };
    r
}

/// A computer with gcloud's own folder and one for each of `folders`, whose profiles the tools on this thread use.
fn computer(folders: &[&str]) -> Computer {
    let computer = Computer::new(&[&["default"], folders].concat());
    computer.profiles().stand_in();
    computer
}

fn path(computer: &Computer, folder: &str) -> String {
    computer.dir(folder).to_str().unwrap().to_string()
}

fn never(_: &McpPendingRequest) -> ApprovalDecision {
    panic!("no window")
}

fn row(label: &str, value: &str) -> (String, String) {
    (label.to_string(), value.to_string())
}

/// The kind of a proposal and its rows, as the window gets them.
fn shown(request: &McpPendingRequest) -> (String, Vec<(String, String)>) {
    let proposal = request.host_proposal.clone().unwrap();
    (proposal.kind, proposal.settings)
}

type Approve<'a> = &'a (dyn Fn(&McpPendingRequest) -> ApprovalDecision + Sync);

fn propose(d: &TestDevice, r: &McpRuntime, name: &str, folder: &str, approve: Approve<'_>) -> Result<Value, String> {
    set(&d.env(), r, &json!({"name": name, "folder": folder}), RequestContext::default(), &CancelToken::default(), approve)
}

fn forget(d: &TestDevice, r: &McpRuntime, name: &str, approve: Approve<'_>) -> Result<Value, String> {
    remove(&d.env(), r, &json!({"name": name}), RequestContext::default(), &CancelToken::default(), approve)
}

/// Has the library search for entitlements as `profile`.
fn search_as(d: &TestDevice, profile: &str) {
    crate::sync::record_commands::edit_records(&d.env(), |state, now| {
        let scope = PamScope {
            id: "00000000000000a1".into(),
            parent: "projects/acme-prod-123456".into(),
            location: "global".into(),
            profile: Some(profile.into()),
            account: Some(OPS.into()),
        };
        pam_records::save_scope(state, scope, now).map_err(|error| crate::error::AppError::Other(error.to_string()))
    })
    .unwrap();
}

fn last(r: &McpRuntime) -> McpAuditEntry {
    r.recent.lock().unwrap().front().unwrap().clone()
}

#[test]
fn the_list_names_the_profiles_of_this_computer_and_nothing_else() {
    let computer = computer(&["acme", "moved"]);
    let (d, r) = (device(), runtime(ApprovalMode::Ask));
    computer.profiles().save("acme", &computer.dir("acme"), false).unwrap();
    computer.profiles().save("moved", &computer.dir("moved"), false).unwrap();
    std::fs::remove_dir_all(computer.dir("moved")).unwrap();
    search_as(&d, "only-in-the-library");

    let value = list(&r, &json!({})).unwrap();
    assert_eq!(
        value,
        json!({"profiles": [
            {"name": null, "status": "ready"},
            {"name": "acme", "status": "ready"},
            {"name": "moved", "status": "folder_missing"},
        ]}),
        "no folder, no account, and no profile that only a record names",
    );
    assert!(r.recent.lock().unwrap().is_empty(), "reading the names is not in AI activity");

    assert!(list(&r, &json!({"name": "acme"})).is_err());
    r.policy.lock().unwrap().enabled = false;
    assert!(list(&r, &json!({})).is_err(), "nothing is answered while AI access is off");
}

#[test]
fn a_new_profile_is_saved_once_the_person_allows_it_in_auto_log_too() {
    for mode in [ApprovalMode::Ask, ApprovalMode::AutoLog] {
        let computer = computer(&["acme"]);
        let (d, r) = (device(), runtime(mode));
        let folder = path(&computer, "acme");
        let asked = AtomicUsize::new(0);
        let value = propose(&d, &r, " acme ", &folder, &|request| {
            asked.fetch_add(1, Ordering::Relaxed);
            assert_eq!(request.alias, "acme");
            let (kind, mut rows) = shown(request);
            assert_eq!(kind, "add_google_cloud_profile");
            // A temporary folder can itself be reached through a link, which the window then says.
            rows.retain(|(label, _)| label != "Resolves to");
            assert_eq!(rows, [row("gcloud folder", &folder), row("Active account", OPS)]);
            assert!(computer.profiles().named().unwrap().is_empty(), "nothing is saved before the person answers");
            ApprovalDecision::Allow
        })
        .unwrap();
        assert_eq!(asked.load(Ordering::Relaxed), 1, "{mode:?}");
        assert_eq!(computer.profiles().dir(Some("acme")).unwrap(), computer.dir("acme"));
        assert_eq!(value["profile"], json!({"name": "acme", "status": "ready"}));
        assert!(!value.to_string().contains(&folder) && !value.to_string().contains(OPS), "{value}");

        let entry = last(&r);
        assert_eq!((entry.outcome.as_str(), entry.google_cloud_profile.as_deref()), ("google_profile_set", Some("acme")));
        assert_eq!((entry.review, entry.stop), (Some(McpReview::Approved), None));
        let entry = serde_json::to_string(&last(&r)).unwrap();
        assert!(!entry.contains(&folder) && !entry.contains(OPS), "AI activity keeps the name only: {entry}");
    }
}

#[test]
fn another_folder_for_a_profile_shows_both_and_how_many_records_use_it() {
    let computer = computer(&["acme", "other"]);
    computer.sign_in("other", "frank@example.com");
    let (d, r) = (device(), runtime(ApprovalMode::Ask));
    computer.profiles().save("acme", &computer.dir("acme"), false).unwrap();
    search_as(&d, "acme");
    let (old, new) = (path(&computer, "acme"), path(&computer, "other"));

    assert_eq!(propose(&d, &r, "acme", &old, &never).unwrap_err(), "Nothing would change.");
    propose(&d, &r, "acme", &new, &|request| {
        let (kind, mut rows) = shown(request);
        assert_eq!(kind, "change_google_cloud_profile");
        rows.retain(|(label, _)| label != "Resolves to");
        assert_eq!(
            rows,
            [
                row("gcloud folder", &format!("{old} → {new}")),
                row("Active account", "ops@example.com → frank@example.com"),
                row("Used by", "1 saved host, database or search scope"),
            ]
        );
        ApprovalDecision::Allow
    })
    .unwrap();
    assert_eq!(computer.profiles().dir(Some("acme")).unwrap(), computer.dir("other"));
}

#[test]
fn a_removed_profile_leaves_its_folder_and_what_names_it() {
    let computer = computer(&["acme"]);
    let (d, r) = (device(), runtime(ApprovalMode::AutoLog));
    computer.profiles().save("acme", &computer.dir("acme"), false).unwrap();
    search_as(&d, "acme");
    let error = forget(&d, &r, "Acme", &never).unwrap_err();
    assert!(error.contains("no Google Cloud profile of that name"), "{error}");

    let value = forget(&d, &r, "acme", &|request| {
        let (kind, rows) = shown(request);
        assert_eq!(kind, "remove_google_cloud_profile");
        assert_eq!(
            rows,
            [
                row("gcloud folder", &path(&computer, "acme")),
                row("Active account", OPS),
                row("Used by", "1 saved host, database or search scope"),
            ]
        );
        ApprovalDecision::Allow
    })
    .unwrap();
    assert_eq!(value["profile"], Value::Null);
    assert!(computer.profiles().named().unwrap().is_empty());
    assert!(computer.dir("acme").join("active_config").exists());
    assert_eq!(google_profiles::uses(&record_runtime::snapshot(&d.env()).unwrap().0).get("acme"), Some(&1));
    assert_eq!(last(&r).outcome, "google_profile_removed");
}

#[test]
fn what_cannot_be_saved_is_refused_before_the_window() {
    let computer = computer(&["acme"]);
    let (d, r) = (device(), runtime(ApprovalMode::Ask));
    let folder = path(&computer, "acme");
    for (name, folder) in [
        ("", folder.as_str()),
        ("default", &folder),
        ("ac\u{202e}me", &folder),
        ("acme", ""),
        ("acme", "acme"),
        ("acme", "$HOME/gcloud"),
        ("acme", &path(&computer, "gone")),
    ] {
        assert!(propose(&d, &r, name, folder, &never).is_err(), "{name:?} {folder:?}");
    }
    let call = |input: Value| set(&d.env(), &r, &input, RequestContext::default(), &CancelToken::default(), &never);
    assert_eq!(call(json!({"name": "acme"})).unwrap_err(), SETTINGS_ONLY);
    assert_eq!(call(json!({"name": "acme", "folder": folder, "account": OPS})).unwrap_err(), SETTINGS_ONLY);
    let call = |input: Value| remove(&d.env(), &r, &input, RequestContext::default(), &CancelToken::default(), &never);
    assert_eq!(call(json!({"name": "acme", "folder": folder})).unwrap_err(), NAME_ONLY);
    assert!(computer.profiles().named().unwrap().is_empty());

    r.policy.lock().unwrap().enabled = false;
    assert!(propose(&d, &r, "acme", &folder, &never).is_err() && forget(&d, &r, "acme", &never).is_err());
}

#[test]
fn nothing_changes_unless_the_person_allows_exactly_what_was_shown() {
    let computer = computer(&["acme", "other"]);
    let (d, r) = (device(), runtime(ApprovalMode::Ask));
    let (acme, other) = (path(&computer, "acme"), path(&computer, "other"));
    for (decision, stop) in [
        (ApprovalDecision::Deny, McpStopKind::Refused),
        // An answer this window never offers.
        (ApprovalDecision::AllowWithAccess, McpStopKind::Error),
        (ApprovalDecision::TimedOut, McpStopKind::NoAnswer),
    ] {
        assert!(propose(&d, &r, "acme", &acme, &|_| decision).is_err());
        let entry = last(&r);
        assert_eq!((entry.outcome.as_str(), entry.stop.map(|stop| stop.kind)), ("google_profile_not_set", Some(stop)), "{decision:?}");
    }
    assert!(computer.profiles().named().unwrap().is_empty());

    // The person added a profile of that name in the settings while the window was open: theirs stays.
    let error = propose(&d, &r, "acme", &acme, &|_| {
        computer.profiles().save("acme", &computer.dir("other"), false).unwrap();
        ApprovalDecision::Allow
    })
    .unwrap_err();
    assert!(error.contains("changed meanwhile"), "{error}");
    assert_eq!(computer.profiles().dir(Some("acme")).unwrap(), computer.dir("other"));
    let error = forget(&d, &r, "acme", &|_| {
        computer.profiles().save("acme", &computer.dir("acme"), true).unwrap();
        ApprovalDecision::Allow
    })
    .unwrap_err();
    assert!(error.contains("changed meanwhile"), "{error}");
    assert_eq!(last(&r).outcome, "google_profile_not_removed");

    // AI access turned off, or its mode changed, withdraws what was asked.
    for change in [|policy: &mut McpPolicy| policy.enabled = false, |policy: &mut McpPolicy| policy.approval_mode = ApprovalMode::AutoLog] {
        *r.policy.lock().unwrap() = McpPolicy { enabled: true, approval_mode: ApprovalMode::Ask, ..Default::default() };
        let withdrawn = propose(&d, &r, "acme", &other, &|_| {
            change(&mut r.policy.lock().unwrap());
            ApprovalDecision::Allow
        });
        assert!(withdrawn.is_err());
        assert_eq!(last(&r).stop.map(|stop| stop.kind), Some(McpStopKind::Canceled));
        assert_eq!(computer.profiles().dir(Some("acme")).unwrap(), computer.dir("acme"));
    }
}

#[cfg(unix)]
#[test]
fn a_link_is_shown_with_where_it_leads_and_may_not_move_meanwhile() {
    let computer = computer(&["acme", "other"]);
    let (d, r) = (device(), runtime(ApprovalMode::Ask));
    let link = computer.dir("link");
    std::os::unix::fs::symlink(computer.dir("acme"), &link).unwrap();
    let real = std::fs::canonicalize(computer.dir("acme")).unwrap();
    let error = propose(&d, &r, "acme", link.to_str().unwrap(), &|request| {
        let (_, rows) = shown(request);
        assert_eq!(rows[..2], [row("gcloud folder", link.to_str().unwrap()), row("Resolves to", real.to_str().unwrap())]);
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(computer.dir("other"), &link).unwrap();
        ApprovalDecision::Allow
    })
    .unwrap_err();
    assert_eq!(error, FOLDER_CHANGED);
    assert!(computer.profiles().named().unwrap().is_empty());
}

#[test]
fn the_tools_say_what_they_take_and_that_the_person_decides() {
    let tools = tool_definitions();
    let hints = |tool: &Value| (tool["annotations"]["readOnlyHint"].as_bool().unwrap(), tool["annotations"]["destructiveHint"].as_bool().unwrap());
    let required = |tool: &Value| tool["inputSchema"].get("required").cloned().unwrap_or(Value::Null);
    let listed: Vec<_> = tools.iter().map(|tool| (tool["name"].as_str().unwrap(), hints(tool), required(tool))).collect();
    assert_eq!(
        listed,
        [
            ("list_google_cloud_profiles", (true, false), Value::Null),
            ("set_google_cloud_profile", (false, false), json!(["name", "folder"])),
            ("remove_google_cloud_profile", (false, true), json!(["name"])),
        ]
    );
    for tool in &tools {
        assert_eq!(tool["inputSchema"]["additionalProperties"], false, "{}", tool["name"]);
        assert!(crate::mcp::records::validate_method(tool["name"].as_str().unwrap()).is_ok());
    }
    for tool in &tools[1..] {
        assert!(tool["description"].as_str().unwrap().contains("Lunport always asks the user, including in Auto-log mode"), "{}", tool["name"]);
    }
}
