use super::*;
use aws_credential_types::provider::ProvideCredentials;

const REGION: &str = "us-east-1";
const PORTAL: &str = "https://acme.awsapps.com/start";
const ACCOUNT: &str = "123456789012";

#[tokio::test]
async fn shared_files_only_resolve_the_explicit_profile_without_endpoint_overrides() {
    let root = tempfile::tempdir().unwrap();
    let aws = root.path().join(".aws");
    std::fs::create_dir(&aws).unwrap();
    std::fs::write(
        aws.join("config"),
        r#"
[profile other]
region = us-east-2
endpoint_url = https://example.invalid/
[profile incomplete]
region = us-east-1
[profile external]
credential_process = invalid
[profile ambient]
role_arn = arn:aws:iam::123456789012:role/ReadOnly
credential_source = Environment
[profile circular]
role_arn = arn:aws:iam::123456789012:role/ReadOnly
source_profile = circular
"#,
    )
    .unwrap();
    std::fs::write(
        aws.join("credentials"),
        r#"
[default]
aws_access_key_id = default-fixture
aws_secret_access_key = unused
[other]
aws_access_key_id = selected-fixture
aws_secret_access_key = synthetic
aws_session_token = temporary
"#,
    )
    .unwrap();
    let profiles = shared(root.path(), true).await.unwrap();
    for name in ["missing", "incomplete", "external", "ambient", "circular"] {
        assert!(resolve(&profiles, name).is_err());
    }
    let (Source::Keys(keys), roles) = resolve(&profiles, "other").unwrap() else {
        panic!()
    };
    assert!(roles.is_empty());
    let config = authenticated(REGION, keys);
    assert!(config.endpoint_url().is_none());
    assert!(config.service_config().is_none());
    assert_eq!(config.region().unwrap().as_ref(), REGION);
    let credentials = config
        .credentials_provider()
        .unwrap()
        .provide_credentials()
        .await
        .unwrap();
    assert_eq!(credentials.access_key_id(), "selected-fixture");
    assert_eq!(credentials.session_token(), Some("temporary"));
    assert!(sdk(REGION).credentials_provider().is_none());
    // Client construction validates runtime defaults without issuing any request.
    aws_sdk_sts::Client::new(&config);
    aws_sdk_sso::Client::new(&sdk(REGION));
    aws_sdk_ssooidc::Client::new(&sdk(REGION));
}

#[tokio::test]
async fn modern_and_legacy_profiles_keep_their_own_session_scope() {
    let root = tempfile::tempdir().unwrap();
    let aws = root.path().join(".aws");
    std::fs::create_dir(&aws).unwrap();
    std::fs::write(
        aws.join("config"),
        format!(
            r#"
[profile legacy]
sso_start_url = {PORTAL}
sso_region = {REGION}
sso_account_id = {ACCOUNT}
sso_role_name = ReadOnly
[profile modern]
sso_session = acme
sso_account_id = {ACCOUNT}
sso_role_name = ReadOnly
[sso-session acme]
sso_start_url = {PORTAL}
sso_region = {REGION}
[profile assumed]
role_arn = arn:aws:iam::{ACCOUNT}:role/ReadOnly
source_profile = modern
"#
        ),
    )
    .unwrap();
    let profiles = shared(root.path(), true).await.unwrap();
    let (Source::Sso(modern, id, role), chain) = resolve(&profiles, "assumed").unwrap() else {
        panic!()
    };
    assert_eq!(id, ACCOUNT);
    assert_eq!(role, "ReadOnly");
    assert_eq!(chain[0].name(), "assumed");
    let (Source::Sso(legacy, ..), _) = resolve(&profiles, "legacy").unwrap() else {
        panic!()
    };
    assert_ne!(modern.scope(), legacy.scope());
    assert_eq!(
        modern.scope(),
        Session::new(PORTAL, REGION, Some("acme")).unwrap().scope()
    );
    assert_eq!(
        legacy.scope(),
        Session::new(PORTAL, REGION, Some(PORTAL)).unwrap().scope()
    );
    assert_ne!(
        modern.scope(),
        Session::new(PORTAL, REGION, None).unwrap().scope()
    );
}

#[test]
fn enrollment_is_private_and_persists_only_the_assignment() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("aws-sso");
    let mut assignment = Assignment {
        start_url: PORTAL.into(),
        region: REGION.into(),
        account_id: ACCOUNT.into(),
        role: "ReadOnly".into(),
        account_name: None,
    };
    let name = assignment.save(&dir).unwrap();
    validate_profile(&name).unwrap();
    let file = local_file(&dir, &name);
    let metadata: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(
        metadata,
        serde_json::json!({
            "start_url": PORTAL, "region": REGION, "account_id": ACCOUNT, "role": "ReadOnly"
        })
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(Assignment::read(&file).unwrap().name().unwrap(), name);
    // The account's name labels the profile. It is no part of which profile this is.
    assignment.account_name = account_label(" Acme Production ");
    assert_eq!(assignment.save(&dir).unwrap(), name);
    let labelled: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(labelled["account_name"], "Acme Production");
    assert_eq!(
        Assignment::read(&file).unwrap().account_name.as_deref(),
        Some("Acme Production")
    );
    assignment.start_url = "https://other.awsapps.com/start".into();
    assert_ne!(assignment.name().unwrap(), name);
    std::fs::write(&file, serde_json::to_vec(&assignment).unwrap()).unwrap();
    assert!(Assignment::read(&file).is_err());
    assignment.role = "../other".into();
    assert!(assignment.save(&dir).is_err());
}

#[cfg(unix)]
#[test]
fn development_rejects_a_profile_link_that_escapes_its_data_root() {
    let root = tempfile::tempdir().unwrap();
    let isolated = root.path().join("development");
    let home = isolated.join("sandbox-home");
    let outside = root.path().join("outside");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(outside, home.join(".aws")).unwrap();
    let policy = crate::write_policy::WritePolicy::Confined { root: isolated };
    // Keep the test-only thread-local policy active for the entire resolution.
    let result = fsutil::with_test_write_policy(policy, || {
        crate::aws::run(Duration::from_secs(3), shared(&home, true))
    });
    assert!(result.is_err());
}

#[tokio::test]
async fn role_chains_use_the_declared_base_even_with_a_self_reference() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(".aws");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(
        dir.join("config"),
        format!(
            r#"
[profile outer]
role_arn = arn:aws:iam::{ACCOUNT}:role/Operations
source_profile = inner
[profile inner]
role_arn = arn:aws:iam::{ACCOUNT}:role/ReadOnly
source_profile = inner
aws_access_key_id = fixture
aws_secret_access_key = synthetic
"#
        ),
    )
    .unwrap();
    let profiles = shared(root.path(), true).await.unwrap();
    for selected in ["inner", "outer"] {
        let (Source::Keys(keys), roles) = resolve(&profiles, selected).unwrap() else {
            panic!()
        };
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0].name(), selected);
        assert_eq!(keys.access_key_id(), "fixture");
    }
    assert!(available_profiles(Ok(profiles), Err(STORAGE.into()))
        .unwrap()
        .contains(&"outer".to_owned()));
}

/// Enrolls an SSO profile in this thread's data root and returns its name.
pub(crate) fn enroll(account_id: &str, role: &str) -> String {
    let assignment = Assignment {
        start_url: PORTAL.into(),
        region: REGION.into(),
        account_id: account_id.into(),
        role: role.into(),
        account_name: None,
    };
    assignment.save(&directory().unwrap()).unwrap()
}

#[test]
fn an_accounts_sso_profile_is_suggested_only_when_there_is_one() {
    let _root = super::super::tests::DataRoot::new();
    assert_eq!(only_sso_profile(ACCOUNT), None);
    enroll("210987654321", "ReadOnly");
    assert_eq!(only_sso_profile(ACCOUNT), None);
    let name = enroll(ACCOUNT, "ReadOnly");
    assert_eq!(only_sso_profile(ACCOUNT), Some(name));
    enroll(ACCOUNT, "Operations");
    assert_eq!(only_sso_profile(ACCOUNT), None);
}

#[test]
fn a_broken_assignment_or_shared_file_does_not_hide_other_profiles() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("aws-sso");
    let assignment = Assignment {
        start_url: PORTAL.into(),
        region: REGION.into(),
        account_id: ACCOUNT.into(),
        role: "ReadOnly".into(),
        account_name: None,
    };
    let name = assignment.save(&dir).unwrap();
    std::fs::write(dir.join("broken.json"), b"{").unwrap();
    let profiles = available_profiles(Err(INVALID.into()), Ok(dir)).unwrap();
    assert_eq!(profiles, [name]);
}

#[tokio::test]
async fn profiles_are_summarised_from_local_files_without_their_keys() {
    const OTHER: &str = "210987654321";
    let root = tempfile::tempdir().unwrap();
    let aws = root.path().join(".aws");
    std::fs::create_dir(&aws).unwrap();
    std::fs::write(
        aws.join("config"),
        format!(
            r#"
[profile legacy]
sso_start_url = {PORTAL}
sso_region = {REGION}
sso_account_id = {ACCOUNT}
sso_role_name = ReadOnly
[profile modern]
sso_session = acme
sso_account_id = {ACCOUNT}
sso_role_name = Operations
[sso-session acme]
sso_start_url = {PORTAL}
sso_region = {REGION}
[profile crossing]
role_arn = arn:aws:iam::{OTHER}:role/teams/Deploy
source_profile = modern
[profile opaque]
role_arn = not-an-arn
source_profile = modern
[profile external]
credential_process = invalid
"#
        ),
    )
    .unwrap();
    std::fs::write(
        aws.join("credentials"),
        r#"
[default]
aws_access_key_id = default-fixture
aws_secret_access_key = synthetic
"#,
    )
    .unwrap();
    let dir = root.path().join("aws-sso");
    let enrolled = |role: &str, account_name: Option<&str>| Assignment {
        start_url: PORTAL.into(),
        region: REGION.into(),
        account_id: OTHER.into(),
        role: role.into(),
        account_name: account_name.map(str::to_owned),
    };
    let named = enrolled("Admin", Some("Acme Production")).save(&dir).unwrap();
    let unnamed = enrolled("ReadOnly", None).save(&dir).unwrap();
    // A name that was altered on disk into something not worth showing is left out.
    let altered = enrolled("Audit", Some("line\nbreak")).save(&dir).unwrap();

    let profiles = shared(root.path(), true).await.unwrap();
    let found = summaries(Ok(profiles), Ok(dir)).unwrap();
    let of = |name: &str| found.iter().find(|profile| profile.name == name).unwrap();
    let scope = |profile: &ProfileSummary| {
        (
            profile.kind,
            profile.account_id.clone().unwrap_or_default(),
            profile.role.clone().unwrap_or_default(),
        )
    };
    let stated = |kind, account: &str, role: &str| (kind, account.to_owned(), role.to_owned());
    assert_eq!(scope(of("legacy")), stated(ProfileKind::Sso, ACCOUNT, "ReadOnly"));
    assert_eq!(scope(of("modern")), stated(ProfileKind::Sso, ACCOUNT, "Operations"));
    // A role chain signs in through IAM Identity Center and ends in the role it names, in that role's account.
    assert_eq!(scope(of("crossing")), stated(ProfileKind::Sso, OTHER, "Deploy"));
    // A role that does not say where it ends is not taken to end where it signed in.
    assert_eq!(scope(of("opaque")), stated(ProfileKind::Sso, "", ""));
    // Only AWS knows whose keys these are.
    assert_eq!(scope(of("default")), stated(ProfileKind::Keys, "", ""));
    assert_eq!(scope(of("external")), stated(ProfileKind::Unavailable, "", ""));
    assert!(found.iter().all(|profile| profile.enrolled == profile.name.starts_with(LOCAL)));
    assert_eq!(scope(of(&named)), stated(ProfileKind::Sso, OTHER, "Admin"));
    assert_eq!(of(&named).account_name.as_deref(), Some("Acme Production"));
    assert_eq!(of(&unnamed).account_name, None);
    assert_eq!(of(&altered).account_name, None);
    assert!(found.iter().all(|profile| profile.enrolled || profile.account_name.is_none()));
    // The names are those the editors already choose from, in the same order.
    let names: Vec<_> = found.iter().map(|profile| profile.name.clone()).collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);
    assert_eq!(found.len(), 9);
}

#[test]
fn an_account_name_is_kept_only_when_it_can_be_shown() {
    assert_eq!(account_label("  Acme  ").as_deref(), Some("Acme"));
    assert_eq!(account_label(""), None);
    assert_eq!(account_label("   "), None);
    assert_eq!(account_label("tab\there"), None);
    assert_eq!(account_label(&"a".repeat(128)).map(|name| name.len()), Some(128));
    assert_eq!(account_label(&"a".repeat(129)), None);
}

#[test]
fn a_role_name_states_its_account_only_as_an_iam_role() {
    let stated = |account: &str, role: &str| Some((account.to_owned(), role.to_owned()));
    assert_eq!(assumed("arn:aws:iam::123456789012:role/ReadOnly"), stated(ACCOUNT, "ReadOnly"));
    assert_eq!(assumed("arn:aws-cn:iam::123456789012:role/a/b/Deploy"), stated(ACCOUNT, "Deploy"));
    for other in [
        "arn:aws:iam::123456789012:user/frank",
        "arn:aws:sts::123456789012:assumed-role/ReadOnly/session",
        "arn:aws:iam::12345:role/ReadOnly",
        "arn:aws:iam:us-east-1:123456789012:role/ReadOnly",
        "arn:aws:iam::123456789012:role/",
        "role/ReadOnly",
        "",
    ] {
        assert_eq!(assumed(other), None, "{other}");
    }
}
