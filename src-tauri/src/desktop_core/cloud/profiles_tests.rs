use super::*;
use crate::{
    desktop_core::{cloud::GoogleIdentity, terminal::Services, tests::open_fixture, HostDraft},
    gcp::{
        oslogin::LoginProfile,
        pam::{EntitlementInfo, Grant},
        profiles::tests::{token_service, Computer, OPS},
        rest::{GcpClient, GcpError},
    },
    sync::{testkit::MemKeychain, transports::TransportKind},
};
use std::{
    path::Path,
    sync::{atomic::AtomicBool, Arc, Mutex},
};

/// A core over `computer`'s profiles, whose token endpoint is `server`.
fn core(computer: &Computer, data: &Path, server: &mockito::Server) -> Arc<DesktopCore> {
    let owner = open_fixture(data, Arc::new(MemKeychain::default())).unwrap();
    assert!(owner.terminals.set(Services::over(computer.profiles(), &format!("{}/token", server.url()))).is_ok());
    owner
}

fn route(profile: Option<&str>) -> TransportKind {
    TransportKind::GcpIap {
        project: "acme-dev-654321".into(),
        zone: "asia-east1-b".into(),
        instance: "web-1".into(),
        interface: "nic0".into(),
        profile: profile.map(str::to_owned),
        account: Some(OPS.into()),
        os_login: false,
        pam: None,
    }
}

fn save_host(owner: &DesktopCore, alias: &str, profile: Option<&str>) {
    let host = HostDraft { alias: alias.into(), hostname: String::new(), user: "frank".into(), port: 22 };
    owner.save_cloud_host(None, host, Some(route(profile))).unwrap();
}

#[test]
fn a_typed_folder_may_start_with_the_home_folder() {
    let home = Path::new("/home/frank");
    for (text, folder) in [
        ("~", "/home/frank"),
        ("~/gcloud/acme", "/home/frank/gcloud/acme"),
        (" /srv/gcloud ", "/srv/gcloud"),
        ("~ops/gcloud", "~ops/gcloud"),
        ("gcloud", "gcloud"),
    ] {
        assert_eq!(typed_folder(text, Some(home)), Path::new(folder), "{text:?}");
    }
    assert_eq!(typed_folder("~/gcloud", None), Path::new("~/gcloud"));
}

#[test]
fn the_profiles_listed_are_the_default_one_this_computers_and_those_the_library_names() {
    let (computer, data) = (Computer::new(&["default", "acme", "moved"]), tempfile::tempdir().unwrap());
    let server = mockito::Server::new();
    let owner = core(&computer, data.path(), &server);
    owner.save_cloud_profile("Acme", computer.dir("acme").to_str().unwrap(), false).unwrap();
    owner.save_cloud_profile("Moved", computer.dir("moved").to_str().unwrap(), false).unwrap();
    std::fs::remove_dir_all(computer.dir("moved")).unwrap();
    save_host(&owner, "web-1", None);
    save_host(&owner, "web-2", Some("Acme"));
    save_host(&owner, "web-3", Some("Elsewhere"));
    owner.save_cloud_scope("projects/acme-prod-123456", "global", GoogleIdentity::new(Some("Acme"), Some(OPS))).unwrap();

    let profile = |name: Option<&str>, folder: ProfileFolder, uses| CloudProfile { name: name.map(str::to_owned), folder, uses };
    assert_eq!(
        owner.cloud_profiles().unwrap(),
        [
            profile(None, ProfileFolder::Ready(computer.dir("default")), 0),
            profile(Some("Acme"), ProfileFolder::Ready(computer.dir("acme")), 2),
            profile(Some("Elsewhere"), ProfileFolder::NotSetUp, 1),
            profile(Some("Moved"), ProfileFolder::Missing(computer.dir("moved")), 0),
        ]
    );

    // Choosing a folder for the name another device saved is adding the profile; taking it away again leaves the host that names it.
    owner.save_cloud_profile("Elsewhere", computer.dir("acme").to_str().unwrap(), false).unwrap();
    assert!(owner.cloud_profiles().unwrap()[2].ready());
    owner.remove_cloud_profile("Elsewhere").unwrap();
    assert_eq!(owner.cloud_profiles().unwrap()[2], profile(Some("Elsewhere"), ProfileFolder::NotSetUp, 1));
    assert_eq!(owner.cloud_library().unwrap().hosts.len(), 3);
}

#[test]
fn each_profiles_accounts_are_checked_with_its_own_sign_in() {
    let (computer, data) = (Computer::new(&["default", "acme"]), tempfile::tempdir().unwrap());
    let mut server = mockito::Server::new();
    // Google knows the sign-in of `acme` only: the same email's in the default folder has expired.
    let refused = server
        .mock("POST", "/token")
        .match_body(mockito::Matcher::UrlEncoded("refresh_token".into(), "refresh-default".into()))
        .with_status(400)
        .with_body(r#"{"error":"invalid_grant"}"#)
        .create();
    let _known = token_service(&mut server, &["acme"]);
    let owner = core(&computer, data.path(), &server);
    owner.save_cloud_profile("Acme", computer.dir("acme").to_str().unwrap(), false).unwrap();
    save_host(&owner, "web-1", Some("Elsewhere"));

    let runtime = tokio::runtime::Runtime::new().unwrap();
    // No test runs this computer's own gcloud: what is known of it is handed on as it is.
    let gcloud = Installed { path: "/opt/tools/bin/gcloud".into(), starts: Err("gcloud failed to load.".into()) };
    let signed_in = owner.sign_ins(runtime.handle(), || Some(gcloud.clone())).unwrap();
    assert_eq!(signed_in.cli, Some(gcloud), "the accounts are read from the files, whether or not gcloud starts");
    let read: Vec<_> = signed_in
        .profiles
        .iter()
        .map(|row| {
            let accounts = row.accounts.as_ref().map(|accounts| accounts.as_ref().unwrap());
            (row.profile.name.as_deref(), accounts.map(|view| (view.active.as_deref(), view.accounts[0].account.as_str(), view.accounts[0].state.as_str())))
        })
        .collect();
    assert_eq!(read, [(None, Some((Some(OPS), OPS, "expired"))), (Some("Acme"), Some((Some(OPS), OPS, "signed_in"))), (Some("Elsewhere"), None)]);
    refused.assert();

    let error = owner.cloud_accounts(runtime.handle(), Some("Elsewhere"), false).err().unwrap();
    assert!(error.contains("“Elsewhere” is not set up on this computer"), "{error}");
    let action = crate::session::gcloud::AccountAction::Activate { account: OPS.into() };
    assert!(owner.cloud_account_action(Some("Elsewhere"), &action, &AtomicBool::new(false), &mut |_| {}).is_err(), "gcloud is not run in another folder");
}

/// Google's PAM, where the account has one entitlement per project; it keeps who requested what.
#[derive(Default)]
struct Pam(Mutex<Vec<(GoogleIdentity, String)>>);

impl GcpClient for Pam {
    fn login_profile(&self, _: &GoogleIdentity, _: &str) -> Result<LoginProfile, GcpError> {
        unreachable!()
    }
    fn import_ssh_public_key(&self, _: &GoogleIdentity, _: &str, _: &str) -> Result<LoginProfile, GcpError> {
        unreachable!()
    }
    fn search_entitlements(&self, _: &GoogleIdentity, scope: &str) -> Result<Vec<EntitlementInfo>, GcpError> {
        Ok(vec![EntitlementInfo { name: format!("{scope}/entitlements/maintenance"), max_duration_secs: None, needs_approval: true, roles: vec![] }])
    }
    fn grants(&self, _: &GoogleIdentity, _: &str) -> Result<Vec<Grant>, GcpError> {
        Ok(vec![])
    }
    fn create_grant(&self, who: &GoogleIdentity, name: &str, _: u32, _: &str) -> Result<Grant, GcpError> {
        self.0.lock().unwrap().push((who.clone(), name.into()));
        Ok(Grant { name: format!("{name}/grants/1"), state: "APPROVAL_AWAITED".into(), requested_duration: None, access_grant_time: None, justification: None })
    }
    fn get_grant(&self, _: &GoogleIdentity, _: &str) -> Result<Grant, GcpError> {
        unreachable!()
    }
}

#[test]
fn a_grant_is_requested_as_the_profile_its_row_was_listed_for() {
    let (computer, data) = (Computer::new(&["default", "acme"]), tempfile::tempdir().unwrap());
    let server = mockito::Server::new();
    let owner = core(&computer, data.path(), &server);
    owner.save_cloud_profile("Acme", computer.dir("acme").to_str().unwrap(), false).unwrap();
    let parent = "projects/acme-dev-654321";
    for profile in [None, Some("Acme")] {
        owner.save_cloud_scope(parent, "global", GoogleIdentity::new(profile, Some(OPS))).unwrap();
    }
    let google = Pam::default();
    let active = |profile: Option<&str>| owner.active_account(profile);
    let catalog = owner.pam_overview_with(&google, &active).unwrap();
    let rows = &catalog.overview.entitlements;
    assert_eq!(rows.iter().map(|row| (row.profile.as_deref(), row.account.as_deref())).collect::<Vec<_>>(), [(None, Some(OPS)), (Some("Acme"), Some(OPS))]);
    let request = |row| owner.request_grant_with(&google, &active, &catalog, row, "Scheduled maintenance", 600, &AtomicBool::new(false));
    request(&rows[1]).unwrap();
    let name = format!("{parent}/locations/global/entitlements/maintenance");
    assert_eq!(*google.0.lock().unwrap(), [(GoogleIdentity::new(Some("Acme"), Some(OPS)), name)]);
    // A row nobody listed, under another profile, asks for nothing.
    assert!(request(&crate::session::pam::PamEntitlementView { profile: Some("Other".into()), ..rows[1].clone() }).is_err());
    assert_eq!(google.0.lock().unwrap().len(), 1);
}
