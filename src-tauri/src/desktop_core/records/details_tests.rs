use super::*;
use crate::desktop_core::{groups, tests::open_fixture};
use crate::sync::testkit::MemKeychain;
use crate::sync::transports::{RouteChange, TransportKind};
use std::sync::Arc;

fn iap_route(project: &str, account: Option<&str>) -> TransportKind {
    TransportKind::GcpIap {
        project: project.into(),
        zone: "asia-east1-b".into(),
        instance: "web-1".into(),
        interface: "nic0".into(),
        profile: None,
        account: account.map(str::to_owned),
        os_login: account.is_some(),
        pam: None,
    }
}

fn draft(alias: &str) -> HostDraft {
    HostDraft {
        alias: alias.into(),
        hostname: format!("{alias}.example.com"),
        user: "frank".into(),
        port: 22,
    }
}

#[test]
fn a_host_whose_jump_host_is_gone_says_which_record_to_change_and_a_ready_one_says_nothing() {
    let root = tempfile::tempdir().unwrap();
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    owner.create_host(&draft("web-1")).unwrap();
    let jump = owner.snapshot().unwrap().hosts.remove(0);
    let details = HostDetails { jump: vec![jump.id.clone()], ..HostDetails::default() };
    owner.save_host_details(None, &draft("web-2"), &details, HostAuthentication::Keep).unwrap();
    let problems = |owner: &DesktopCore| -> Vec<_> {
        owner.snapshot().unwrap().hosts.into_iter().map(|host| (host.draft.alias, host.ready, host.problem)).collect()
    };
    assert!(problems(&owner).iter().all(|(_, ready, problem)| *ready && problem.is_none()));
    // As a deletion made on another device arrives.
    owner
        .with_env(|env| {
            crate::sync::record_commands::edit_records(env, |state, _| {
                let mut next = state.clone();
                next.local.hosts.remove(&crate::sync::record::record_key(crate::sync::record::RecordKind::Host, &jump.id));
                Ok(next)
            })
        })
        .unwrap();
    let left = problems(&owner);
    let [(alias, ready, Some(problem))] = &left[..] else { panic!("{left:?}") };
    assert_eq!((alias.as_str(), *ready), ("web-2", false));
    assert!(problem.starts_with("The jump host of “web-2” is not in the library"), "{problem}");
}

#[test]
fn tags_notes_and_jump_hosts_are_saved_with_the_host_and_kept_by_other_edits() {
    let root = tempfile::tempdir().unwrap();
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    owner.create_host(&draft("web-1")).unwrap();
    let jump = owner.snapshot().unwrap().hosts.remove(0);
    assert_eq!(jump.details, HostDetails::default());
    let details = HostDetails {
        tags: tags_from_text(" prod, web ,, "),
        notes: "Primary web host\nBehind web-1".into(),
        jump: vec![jump.id.clone()],
        inherit: Vec::new(),
    };
    assert_eq!(details.tags, ["prod", "web"]);
    owner
        .save_host_details(None, &draft("web-2"), &details, HostAuthentication::Keep)
        .unwrap();
    let saved = |owner: &DesktopCore| {
        let hosts = owner.snapshot().unwrap().hosts;
        hosts
            .into_iter()
            .find(|h| h.draft.alias != "web-1")
            .unwrap()
    };
    let host = saved(&owner);
    assert_eq!(host.details, details);
    assert!(host.inherited.is_some());

    let mut renamed = draft("web-3");
    renamed.port = 2222;
    owner.update_host(&host, &renamed).unwrap();
    let host = saved(&owner);
    assert_eq!(host.details, details);

    let mut cleared = details.clone();
    cleared.tags.clear();
    cleared.jump.clear();
    assert!(owner
        .save_host_details(Some(&jump), &renamed, &cleared, HostAuthentication::Keep)
        .is_err());
    owner
        .save_host_details(Some(&host), &renamed, &cleared, HostAuthentication::Keep)
        .unwrap();
    drop(owner);
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let host = saved(&owner);
    assert_eq!(host.details, cleared);
    assert_eq!(host.draft, renamed);
    owner
        .with_env(|env| {
            let state = record_runtime::snapshot(env)?.0;
            let payload = repo::get_host(&state, &host.id).unwrap().host.payload;
            assert_eq!(payload.schema, HOST_SCHEMA);
            assert_eq!(payload.notes, details.notes);
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_grouped_host_can_take_a_setting_from_its_group_or_override_it() {
    let root = tempfile::tempdir().unwrap();
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let mut group = groups::new_group();
    group.name = "Operations".into();
    group.defaults.user = Some("ops".into());
    group.defaults.port = Some(2222);
    owner
        .save_group(None, &groups::HostScope::Local, &group, true)
        .unwrap();
    owner.create_host(&draft("web-1")).unwrap();
    let snapshot = owner.snapshot().unwrap();
    owner
        .move_host_to_group(&snapshot.hosts[0], Some(&snapshot.groups.entries[0]))
        .unwrap();
    let host = owner.snapshot().unwrap().hosts.remove(0);
    assert!(host.details.inherit.is_empty());
    assert_eq!((host.effective_port, host.draft.port), (22, 22));
    let inherited = host.inherited.clone().unwrap();
    assert_eq!((inherited.user.as_str(), inherited.port), ("ops", 2222));
    assert_eq!(inherited.source(InheritedField::User), Some("Operations"));
    assert_eq!(inherited.source(InheritedField::Port), Some("Operations"));
    assert_eq!(inherited.source(InheritedField::Jump), None);
    assert_eq!(inherited.auth_label, "Password");

    let mut details = host.details.clone();
    details.inherit = vec![InheritedField::User, InheritedField::Port];
    owner
        .save_host_details(Some(&host), &host.draft, &details, HostAuthentication::Keep)
        .unwrap();
    let host = owner.snapshot().unwrap().hosts.remove(0);
    assert!(host.inherits_user && host.inherits_port && !host.inherits_auth);
    assert_eq!(host.effective_port, 2222);
    assert_eq!(host.draft, draft("web-1"));

    let mut changed = host.draft.clone();
    changed.port = 2200;
    assert_eq!(
        owner
            .save_host_details(Some(&host), &changed, &details, HostAuthentication::Keep)
            .err()
            .as_deref(),
        Some("Edit inherited connection fields in the host group.")
    );
    let mut by_group = details.clone();
    by_group.inherit.push(InheritedField::Authentication);
    assert_eq!(
        owner
            .save_host_details(
                Some(&host),
                &host.draft,
                &by_group,
                HostAuthentication::Interactive
            )
            .err()
            .as_deref(),
        Some("Authentication is set by the host group.")
    );

    details.inherit = vec![InheritedField::User];
    owner
        .save_host_details(Some(&host), &changed, &details, HostAuthentication::Keep)
        .unwrap();
    let host = owner.snapshot().unwrap().hosts.remove(0);
    assert!(host.inherits_user && !host.inherits_port);
    assert_eq!(host.effective_port, 2200);
    assert_eq!(host.details.inherit, [InheritedField::User]);
    assert!(host.group_id.is_some());
}

#[test]
fn the_editor_names_the_first_field_that_cannot_be_saved() {
    let details = HostDetails::default();
    let problem = |edit: &dyn Fn(&mut HostDraft)| {
        let mut host = draft("web-1");
        edit(&mut host);
        host_problem(None, &host, &details)
    };
    assert_eq!(problem(&|_| {}), None);
    for alias in ["", "-web", "web 1"] {
        assert_eq!(
            problem(&|h| h.alias = alias.into()),
            Some("Enter a valid alias without spaces.")
        );
    }
    for hostname in ["", "web 1.example.com"] {
        assert_eq!(
            problem(&|h| h.hostname = hostname.into()),
            Some("Enter a hostname or IP address without spaces.")
        );
    }
    assert_eq!(
        problem(&|h| h.port = 0),
        Some("Port must be between 1 and 65535.")
    );
    assert_eq!(
        problem(&|h| h.user = "frank example".into()),
        Some("Username cannot contain spaces or control characters.")
    );
    let own = "00000000000000a1";
    let jumps = |ids: &[&str]| HostDetails {
        jump: ids.iter().map(|id| (*id).to_owned()).collect(),
        ..Default::default()
    };
    let other: Vec<String> = (2..8).map(|n| format!("00000000000000a{n}")).collect();
    let other: Vec<&str> = other.iter().map(String::as_str).collect();
    assert_eq!(
        host_problem(Some(own), &draft("web-1"), &jumps(&other[..5])),
        None
    );
    for refused in [
        jumps(&other),
        jumps(&[other[0], other[0]]),
        jumps(&[own]),
        jumps(&["web-2"]),
    ] {
        assert_eq!(
            host_problem(Some(own), &draft("web-1"), &refused),
            Some("Choose up to five distinct jump hosts.")
        );
    }
    let root = tempfile::tempdir().unwrap();
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    assert_eq!(
        owner
            .save_host_details(None, &draft("web 1"), &details, HostAuthentication::Keep)
            .err()
            .as_deref(),
        Some("Enter a valid alias without spaces.")
    );
    assert!(owner.snapshot().unwrap().hosts.is_empty());
}

#[test]
fn a_duplicated_host_keeps_the_source_group_and_settings_under_its_own_name() {
    let root = tempfile::tempdir().unwrap();
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let mut group = groups::new_group();
    group.name = "Operations".into();
    owner
        .save_group(None, &groups::HostScope::Local, &group, true)
        .unwrap();
    let details = HostDetails {
        tags: vec!["prod".into()],
        notes: "Primary web host".into(),
        ..Default::default()
    };
    owner
        .save_host_details(None, &draft("web-1"), &details, HostAuthentication::Password)
        .unwrap();
    let snapshot = owner.snapshot().unwrap();
    owner
        .move_host_to_group(&snapshot.hosts[0], Some(&snapshot.groups.entries[0]))
        .unwrap();
    let moved = owner.snapshot().unwrap().hosts.remove(0);
    // The source reaches its instance through an IAP route, saved with it in the same write.
    let route = iap_route("acme-dev-654321", Some("frank@example.com"));
    owner
        .save_host_with_route(
            Some(&moved),
            &moved.draft,
            &moved.details,
            HostAuthentication::Keep,
            Some(&RouteChange {
                expected: None,
                kind: Some(route.clone()),
            }),
        )
        .unwrap();
    let source = owner.snapshot().unwrap().hosts.remove(0);

    let mut copy = source.draft.clone();
    copy.alias = "web-1-copy".into();
    owner
        .duplicate_host(
            &source,
            &copy,
            &source.details,
            HostAuthentication::Keep,
            Some(route.clone()),
        )
        .unwrap();
    let hosts = owner.snapshot().unwrap().hosts;
    assert_eq!(hosts.len(), 2);
    let duplicate = hosts.iter().find(|h| h.draft.alias == "web-1-copy").unwrap();
    assert_ne!(duplicate.id, source.id);
    assert_eq!(duplicate.draft.hostname, source.draft.hostname);
    assert_eq!(duplicate.group_id, source.group_id);
    assert_eq!(duplicate.details, source.details);
    assert!(duplicate.password_auth);
    assert!(duplicate.fingerprint().is_none());
    assert!(hosts.iter().any(|h| h.id == source.id && h.draft.alias == "web-1"));
    // The copy has a route of its own, the source's, and the source keeps its route.
    let route_of = |id: &str| owner.host_route(Some(id)).unwrap().route.map(|r| r.kind);
    assert_eq!(route_of(&duplicate.id), Some(route.clone()));
    assert_eq!(route_of(&source.id), Some(route.clone()));

    // A copy the person switched to Address is saved without a route.
    let mut plain = source.draft.clone();
    plain.alias = "web-1-plain".into();
    owner
        .duplicate_host(&source, &plain, &source.details, HostAuthentication::Keep, None)
        .unwrap();
    let plain = owner
        .snapshot()
        .unwrap()
        .hosts
        .into_iter()
        .find(|h| h.draft.alias == "web-1-plain")
        .unwrap();
    assert_eq!(route_of(&plain.id), None);

    assert_eq!(
        owner
            .duplicate_host(
                &source,
                &draft("web 2"),
                &source.details,
                HostAuthentication::Keep,
                None
            )
            .err()
            .as_deref(),
        Some("Enter a valid alias without spaces.")
    );
}

#[test]
fn the_host_editor_saves_a_route_with_the_host_and_removes_it_with_address() {
    let root = tempfile::tempdir().unwrap();
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let route = iap_route("acme-prod-123456", None);
    // A new IAP host has no hostname of its own: it takes the instance's.
    let mut fresh = draft("web-1");
    fresh.hostname.clear();
    owner
        .save_host_with_route(
            None,
            &fresh,
            &HostDetails::default(),
            HostAuthentication::Keep,
            Some(&RouteChange {
                expected: None,
                kind: Some(route.clone()),
            }),
        )
        .unwrap();
    let host = owner.snapshot().unwrap().hosts.remove(0);
    assert_eq!(host.draft.hostname, "web-1");
    assert!(host.route.is_some());
    let saved = owner.host_route(Some(&host.id)).unwrap();
    assert_eq!(saved.route.as_ref().map(|r| r.kind.clone()), Some(route.clone()));
    assert!(saved.writable);
    assert!(crate::desktop_core::cloud::route_problem(&route).is_none());

    // A save that leaves the route as it is sends no route change; one that expects no route where there is one is refused.
    let mut renamed = host.draft.clone();
    renamed.user = "deploy".into();
    owner
        .save_host_with_route(Some(&host), &renamed, &host.details, HostAuthentication::Keep, None)
        .unwrap();
    let host = owner.snapshot().unwrap().hosts.remove(0);
    assert_eq!(host.draft.user, "deploy");
    assert!(owner
        .save_host_with_route(
            Some(&host),
            &host.draft,
            &host.details,
            HostAuthentication::Keep,
            Some(&RouteChange { expected: None, kind: None }),
        )
        .is_err());

    // Address removes the route.
    let host = owner.snapshot().unwrap().hosts.remove(0);
    owner
        .save_host_with_route(
            Some(&host),
            &host.draft,
            &host.details,
            HostAuthentication::Keep,
            Some(&RouteChange {
                expected: saved.route.clone(),
                kind: None,
            }),
        )
        .unwrap();
    assert!(owner.host_route(Some(&host.id)).unwrap().route.is_none());
    assert!(owner.snapshot().unwrap().hosts[0].route.is_none());
}

#[test]
fn ssm_saves_replace_the_address_and_track_changes_to_the_aws_endpoint() {
    let root = tempfile::tempdir().unwrap();
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let account = "123456789012";
    let instance = "i-0123456789abcdef0";
    let mut current = None;
    for region in ["ap-northeast-1", "us-east-1"] {
        let kind = TransportKind::AwsSsm { account_id: account.into(), region: region.into(), instance: instance.into() };
        let previous = current.as_ref();
        owner.save_host_with_route(
            previous,
            &draft("web-1"),
            &HostDetails::default(),
            HostAuthentication::Keep,
            Some(&RouteChange {
                expected: previous.and_then(|host| host.route.clone()),
                kind: Some(kind.clone()),
            }),
        ).unwrap();
        let host = owner.snapshot().unwrap().hosts.remove(0);
        assert_eq!(host.draft.hostname, crate::aws::hostname(account, region, instance));
        assert_eq!(host.route.as_ref().unwrap().kind, kind);
        assert!(host.check_description().contains("AWS SSM"));
        assert!(owner.with_env(|env| crate::connection_probe::saved_target(env, &host.id)).is_err());
        current = Some(host);
    }
    let host = current.unwrap();
    let direct = draft("web-1");
    owner.save_host_with_route(
        Some(&host),
        &direct,
        &host.details,
        HostAuthentication::Keep,
        Some(&RouteChange { expected: host.route.clone(), kind: None }),
    ).unwrap();
    let updated = owner.snapshot().unwrap().hosts.remove(0);
    assert_eq!(updated.draft.hostname, direct.hostname);
    assert!(updated.route.is_none());
}

#[test]
fn grouped_creation_keeps_reviewed_defaults_and_uses_the_persisted_host_id() {
    let root = tempfile::tempdir().unwrap();
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let mut parent = groups::new_group();
    parent.name = "Operations".into();
    parent.defaults.user = Some("ops".into());
    parent.defaults.port = Some(2222);
    owner.save_group(None, &HostScope::Local, &parent, true).unwrap();

    let parent = owner.snapshot().unwrap().groups.entries.remove(0);
    let mut child = groups::new_group();
    child.name = "Web".into();
    child.parent_id = Some(parent.group.id.clone());
    owner.save_group(None, &HostScope::Local, &child, false).unwrap();
    let snapshot = owner.snapshot().unwrap();
    let group = snapshot.groups.entries.iter().find(|g| g.group.payload == child).unwrap();
    let destination = snapshot.groups.host_destination(group).unwrap();
    let preview = destination.defaults().unwrap();
    assert_eq!(preview.source(InheritedField::User), Some("Operations"));

    let details = HostDetails {
        inherit: vec![InheritedField::User],
        ..Default::default()
    };
    let target = owner.create_editor_host(
        &draft("web-1"),
        &details,
        HostAuthentication::Password,
        None,
        Some(&destination),
    ).unwrap();
    let host = owner.snapshot().unwrap().hosts.remove(0);
    assert_eq!(host.id, target.host_id());
    assert_eq!(host.group_id.as_deref(), Some(group.group.id.as_str()));
    assert_eq!(host.effective_user, "ops");
    assert_eq!(host.effective_port, 22);
    assert_eq!(host.draft.user, "frank");
    assert!(host.ready);

    // A failed credential write leaves the committed host available for retry by ID.
    let oversized = HostPasswordValue::new("x".repeat(16 * 1024 + 1));
    assert!(owner.change_host_password(&target, Some(oversized)).is_err());
    assert!(!owner.host_password_status(&host).unwrap());
    owner.change_host_password(&target, Some(HostPasswordValue::new("fixture".into()))).unwrap();
    assert!(owner.host_password_status(&host).unwrap());
    let hosts = owner.snapshot().unwrap().hosts;
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].id, target.host_id());

    let mut changed_parent = parent.group.payload.clone();
    changed_parent.defaults.user = Some("frank".into());
    owner.save_group(Some(&parent), &HostScope::Local, &changed_parent, false).unwrap();
    let stale = owner.create_editor_host(
        &draft("web-2"),
        &details,
        HostAuthentication::Keep,
        None,
        Some(&destination),
    );
    assert!(stale.is_err());
    assert_eq!(owner.snapshot().unwrap().hosts.len(), 1);
}

#[test]
fn grouped_creation_rejects_changed_and_deleted_destinations_without_writing_a_host() {
    let root = tempfile::tempdir().unwrap();
    let owner = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let mut group = groups::new_group();
    group.name = "Operations".into();
    owner.save_group(None, &HostScope::Local, &group, true).unwrap();
    let original = owner.snapshot().unwrap().groups;
    let original_group = &original.entries[0];
    group.name = "Web".into();
    owner.save_group(Some(original_group), &HostScope::Local, &group, false).unwrap();
    let create = |group: Option<&groups::HostGroupDestination>| {
        owner.create_editor_host(
            &draft("web-1"),
            &HostDetails::default(),
            HostAuthentication::Keep,
            None,
            group,
        )
    };
    assert!(create(original.host_destination(original_group).as_ref()).is_err());
    let current = owner.snapshot().unwrap().groups;
    owner.remove_group(&current.entries[0], &current).unwrap();
    assert!(create(current.host_destination(&current.entries[0]).as_ref()).is_err());
    assert!(owner.snapshot().unwrap().hosts.is_empty());

    let target = create(None).unwrap();
    let host = owner.snapshot().unwrap().hosts.remove(0);
    assert_eq!(host.id, target.host_id());
    assert!(host.group_id.is_none());
}
