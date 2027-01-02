use super::*;
use crate::{
    desktop_core::tests::open_fixture,
    gcp::{
        oslogin::LoginProfile,
        pam::{EntitlementInfo, Grant},
        rest::GcpError,
    },
    sync::testkit::MemKeychain,
};
use std::sync::{Arc, Mutex};

const ACCOUNT: &str = "frank@example.com";
const PARENT: &str = "projects/acme-dev-654321";
const NAME: &str = "projects/acme-dev-654321/locations/global/entitlements/maintenance";

fn route() -> TransportKind {
    TransportKind::GcpIap {
        project: "acme-dev-654321".into(),
        zone: "asia-east1-b".into(),
        instance: "web-1".into(),
        interface: "nic1".into(),
        profile: None,
        account: Some(ACCOUNT.into()),
        os_login: true,
        pam: Some(PamCheck {
            entitlements: vec!["maintenance".into()],
            location: "global".into(),
            duration_secs: 1800,
            justification: None,
        }),
    }
}
#[test]
fn iap_host_and_route_save_atomically_and_detect_independent_changes() {
    let dir = tempfile::tempdir().unwrap();
    let owner = open_fixture(dir.path(), Arc::new(MemKeychain::default())).unwrap();
    let draft = HostDraft {
        alias: "web-1".into(),
        hostname: String::new(),
        user: "frank_example_com".into(),
        port: 22,
    };
    let mut invalid = route();
    let TransportKind::GcpIap { interface, .. } = &mut invalid else { panic!("expected IAP") };
    *interface = "invalid interface".into();
    assert!(owner
        .save_cloud_host(None, draft.clone(), Some(invalid))
        .is_err());
    assert!(owner.cloud_library().unwrap().hosts.is_empty());
    owner.save_cloud_host(None, draft, Some(route())).unwrap();
    let original = owner.cloud_library().unwrap().hosts.remove(0);
    assert_eq!(original.host.draft.hostname, "web-1");
    let mut changed = route();
    let TransportKind::GcpIap { interface, .. } = &mut changed else { panic!("expected IAP") };
    *interface = "nic0".into();
    owner
        .save_cloud_host(
            Some(&original),
            original.host.draft.clone(),
            Some(changed.clone()),
        )
        .unwrap();
    assert!(owner
        .save_cloud_host(Some(&original), original.host.draft.clone(), None)
        .is_err());
    let current = owner.cloud_library().unwrap().hosts.remove(0);
    assert_eq!(current.route.as_ref().unwrap().kind, changed);
    let mut updated_host = current.host.draft.clone();
    updated_host.port = 2222;
    owner.update_host(&current.host, &updated_host).unwrap();
    assert!(owner
        .save_cloud_host(Some(&current), current.host.draft.clone(), None)
        .is_err());
    let current = owner.cloud_library().unwrap().hosts.remove(0);
    owner
        .save_cloud_host(Some(&current), current.host.draft.clone(), None)
        .unwrap();
    let direct = owner.cloud_library().unwrap().hosts.remove(0);
    assert_eq!(direct.host.draft.port, 2222);
    assert!(direct.route.is_none());
}

#[derive(Default)]
struct Google {
    requests: Mutex<Vec<(String, String, u32, String)>>,
}
impl GcpClient for Google {
    fn login_profile(&self, _: &GoogleIdentity, _: &str) -> Result<LoginProfile, GcpError> {
        unreachable!()
    }
    fn import_ssh_public_key(
        &self,
        _: &GoogleIdentity,
        _: &str,
        _: &str,
    ) -> Result<LoginProfile, GcpError> {
        unreachable!()
    }
    fn search_entitlements(
        &self,
        who: &GoogleIdentity,
        scope: &str,
    ) -> Result<Vec<EntitlementInfo>, GcpError> {
        assert_eq!(who.account.as_deref(), Some(ACCOUNT));
        assert_eq!(scope, format!("{PARENT}/locations/global"));
        Ok(vec![EntitlementInfo {
            name: NAME.into(),
            max_duration_secs: Some(1200),
            needs_approval: true,
            roles: vec![],
        }])
    }
    fn grants(&self, who: &GoogleIdentity, name: &str) -> Result<Vec<Grant>, GcpError> {
        assert_eq!(who.account.as_deref(), Some(ACCOUNT));
        assert_eq!(name, NAME);
        Ok(vec![])
    }
    fn create_grant(
        &self,
        who: &GoogleIdentity,
        name: &str,
        duration: u32,
        reason: &str,
    ) -> Result<Grant, GcpError> {
        self.requests.lock().unwrap().push((
            who.account.clone().unwrap(),
            name.into(),
            duration,
            reason.into(),
        ));
        Ok(Grant {
            name: format!("{name}/grants/1"),
            state: "APPROVAL_AWAITED".into(),
            requested_duration: None,
            access_grant_time: None,
            justification: None,
        })
    }
    fn get_grant(&self, _: &GoogleIdentity, _: &str) -> Result<Grant, GcpError> {
        unreachable!()
    }
}

#[test]
fn pam_requests_use_the_reviewed_account_scope_and_duration() {
    let dir = tempfile::tempdir().unwrap();
    let owner = open_fixture(dir.path(), Arc::new(MemKeychain::default())).unwrap();
    let google = Google::default();
    let active = |account: &'static str| move |_: Option<&str>| Some(account.to_owned());
    assert!(owner.save_cloud_scope("invalid", "global", GoogleIdentity::default()).is_err());
    owner.save_cloud_scope(PARENT, "global", GoogleIdentity::default()).unwrap();
    let catalog = owner.pam_overview_with(&google, &active(ACCOUNT)).unwrap();
    let row = &catalog.overview.entitlements[0];
    let cancel = AtomicBool::new(false);
    let request = |account, seconds| {
        owner.request_grant_with(
            &google,
            &active(account),
            &catalog,
            row,
            "Scheduled maintenance",
            seconds,
            &cancel,
        )
    };
    assert!(request(ACCOUNT, 3600).is_err());
    assert!(request("ops@example.com", 600).is_err());
    cancel.store(true, Ordering::Release);
    assert!(request(ACCOUNT, 600).is_err());
    assert!(google.requests.lock().unwrap().is_empty());
    cancel.store(false, Ordering::Release);
    assert_eq!(
        request(ACCOUNT, 600).unwrap().state,
        "approval_awaited"
    );
    assert_eq!(
        *google.requests.lock().unwrap(),
        vec![(
            ACCOUNT.into(),
            NAME.into(),
            600,
            "Scheduled maintenance".into()
        )]
    );
    let checked = owner.pam_overview_with(&google, &active(ACCOUNT)).unwrap();
    assert_eq!(
        checked.overview.entitlements[0]
            .memory
            .as_ref()
            .unwrap()
            .duration_secs,
        600
    );
    let saved = owner.cloud_library().unwrap().scopes.remove(0);
    owner.remove_cloud_scope(&saved).unwrap();
    assert!(owner.remove_cloud_scope(&saved).is_err());
    assert!(request(ACCOUNT, 600).is_err());
    assert_eq!(google.requests.lock().unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn desktop_account_actions_use_only_listed_accounts_and_hide_what_gcloud_does_not_call_an_error() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let _serial = cli::TEST_RUNS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config");
    let credentials = config.join("legacy_credentials").join(ACCOUNT);
    fs::create_dir_all(&credentials).unwrap();
    fs::write(
        credentials.join("adc.json"),
        r#"{"type":"authorized_user"}"#,
    )
    .unwrap();
    let path = dir.path().join("gcloud");
    fs::write(&path,"#!/bin/sh\ncase \"$1:$2\" in\n'config:set') test \"$3\" = account && test \"$4\" = frank@example.com;;\n'auth:login') echo 'https://accounts.google.com/signin' >&2;;\n*) echo 'private diagnostic text' >&2; exit 1;;\nesac\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let tokens = auth::StaticToken("fixture".into());
    let cancel = AtomicBool::new(false);
    let mut urls = vec![];
    let mut run = |action: AccountAction| {
        run_account_action(
            &action,
            path.clone(),
            None,
            &config,
            &tokens,
            &cancel,
            &mut |url| urls.push(url),
        )
    };
    assert!(run(AccountAction::Activate {
        account: "ops@example.com".into()
    })
    .is_err());
    assert!(run(AccountAction::Activate {
        account: ACCOUNT.into()
    })
    .unwrap()
    .contains(ACCOUNT));
    assert!(run(AccountAction::SignIn {
        account: ACCOUNT.into()
    })
    .is_ok());
    let result = run(AccountAction::Remove {
        account: ACCOUNT.into(),
    })
    .unwrap_err();
    assert_eq!(result, "gcloud could not remove frank@example.com.");
    assert_eq!(urls, ["https://accounts.google.com/signin"]);
}

#[cfg(unix)]
#[test]
fn a_gcloud_that_does_not_load_says_why_and_a_cancelled_action_says_only_that() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let _serial = cli::TEST_RUNS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gcloud");
    fs::write(&path, "#!/bin/sh\necho 'ERROR: gcloud failed to load. You are running gcloud with Python 3.9, which is no longer supported by gcloud.' >&2\necho 'private diagnostic text' >&2\nexit 1\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let add = |cancelled: bool| {
        run_account_action(
            &AccountAction::Add,
            path.clone(),
            Some("acme"),
            dir.path(),
            &auth::StaticToken("fixture".into()),
            &AtomicBool::new(cancelled),
            &mut |_| {},
        )
        .unwrap_err()
    };
    assert_eq!(
        add(false),
        "gcloud could not sign in: gcloud failed to load. You are running gcloud with Python 3.9, which is no longer supported by gcloud."
    );
    assert_eq!(add(true), "Google account action cancelled.");
}
