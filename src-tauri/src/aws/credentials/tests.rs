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
    };
    let name = assignment.save(&dir).unwrap();
    std::fs::write(dir.join("broken.json"), b"{").unwrap();
    let profiles = available_profiles(Err(INVALID.into()), Ok(dir)).unwrap();
    assert_eq!(profiles, [name]);
}
