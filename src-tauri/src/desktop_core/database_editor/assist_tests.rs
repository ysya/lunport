use super::*;
use crate::desktop_core::{tests::open_fixture, HostDraft};
use crate::sync::databases::TlsMode;
use crate::sync::testkit::MemKeychain;
use std::sync::Arc;

#[test]
fn a_pasted_url_fills_the_server_and_hands_its_password_over_once() {
    let mut url = read_connection_url(
        " postgresql://frank:fixture%20value@web-1.example.com:6432/orders?sslmode=require&connect_timeout=5 "
            .into(),
    )
    .unwrap();
    assert_eq!(
        (
            url.server.host.as_str(),
            url.server.port,
            url.server.user.as_str()
        ),
        ("web-1.example.com", 6432, "frank")
    );
    assert_eq!(url.server.tls, TlsMode::Require);
    assert_eq!(url.database, "orders");
    assert_eq!(
        url.notes,
        ["connect_timeout is not used: Lunport sets its own."]
    );
    assert_eq!(url.take_password().as_deref(), Some("fixture value"));
    assert!(url.take_password().is_none());

    let mut bare = read_connection_url("postgres://frank@web-1".into()).unwrap();
    assert_eq!((bare.server.port, bare.database.as_str()), (5432, "frank"));
    assert!(bare.take_password().is_none());
    for (text, sentence) in [
        (
            "mysql://frank@web-1/orders",
            "This is not a PostgreSQL connection URL.",
        ),
        ("postgresql://web-1/orders", "The URL names no user."),
        (
            "postgresql://frank@web-1,web-2/orders",
            "More than one host is not supported.",
        ),
    ] {
        assert_eq!(
            read_connection_url(text.into()).err().as_deref(),
            Some(sentence)
        );
    }
}

#[test]
fn listed_instances_read_as_the_editor_shows_them() {
    let instance = |public_ip, private_ip, iam_authentication| InstanceSummary {
        name: "orders".into(),
        region: "asia-east1".into(),
        database_version: "POSTGRES_16".into(),
        public_ip,
        private_ip,
        iam_authentication,
    };
    assert_eq!(version_name("POSTGRES_16"), "PostgreSQL 16");
    assert_eq!(version_name("POSTGRES_9_6"), "POSTGRES_9_6");
    assert_eq!(version_name(""), "PostgreSQL");
    assert_eq!(
        addresses(&instance(true, true, true)),
        "Public IP and private IP"
    );
    assert_eq!(addresses(&instance(true, false, true)), "Public IP");
    assert_eq!(addresses(&instance(false, true, true)), "Private IP only");
    assert_eq!(addresses(&instance(false, false, true)), "No IP address");
    assert!(instance_problem(&instance(true, true, true)).is_none());
    assert_eq!(
        instance_problem(&instance(true, true, false)),
        Some("IAM sign-in is off on this instance.")
    );
    assert!(is_project_id("acme-dev-654321"));
    assert!(!is_project_id("acme"));
}

#[test]
fn instances_are_not_asked_for_without_a_project_or_for_an_account_that_is_no_address() {
    let root = tempfile::tempdir().unwrap();
    let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let listed = core.cloud_sql_instances(&GoogleIdentity::default(), "acme").unwrap();
    assert!(listed.instances.is_empty() && listed.jump_hosts.is_empty());
    assert_eq!(
        core.cloud_sql_instances(&GoogleIdentity::new(None, Some("frank")), "acme-dev-654321")
            .err()
            .as_deref(),
        Some("Enter the Google account as an email address.")
    );
}

#[test]
fn jump_hosts_are_the_hosts_whose_own_iap_route_is_in_the_project() {
    let root = tempfile::tempdir().unwrap();
    let core = open_fixture(root.path(), Arc::new(MemKeychain::default())).unwrap();
    let host = |alias: &str| HostDraft {
        alias: alias.into(),
        hostname: alias.into(),
        user: "frank_example_com".into(),
        port: 22,
    };
    let route = |project: &str| TransportKind::GcpIap {
        project: project.into(),
        zone: "asia-east1-b".into(),
        instance: "web-1".into(),
        interface: "nic0".into(),
        profile: None,
        account: Some("frank@example.com".into()),
        os_login: false,
        pam: None,
    };
    core.save_cloud_host(None, host("web-1"), Some(route("acme-dev-654321")))
        .unwrap();
    core.save_cloud_host(None, host("web-2"), Some(route("acme-prod-123456")))
        .unwrap();
    core.create_host(&host("web-3")).unwrap();
    let state = core
        .with_env(|env| record_runtime::snapshot(env).map(|(state, _)| state))
        .unwrap();
    let alias = |id: &String| {
        let hosts = core.snapshot().unwrap().hosts;
        hosts
            .into_iter()
            .find(|host| &host.id == id)
            .unwrap()
            .draft
            .alias
    };
    let found = jump_hosts(&state, "acme-dev-654321").unwrap();
    assert_eq!(found.iter().map(alias).collect::<Vec<_>>(), ["web-1"]);
    assert!(jump_hosts(&state, "acme-other-000000").unwrap().is_empty());
}
