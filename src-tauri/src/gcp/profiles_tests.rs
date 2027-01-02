use super::*;
use crate::gcp::auth::{FileStore, TokenSource};
use std::sync::{Arc, Barrier};

pub(crate) const OPS: &str = "ops@example.com";

/// A computer with gcloud's own folder (`default`) and a folder per name, each signed in as `ops@example.com` with a refresh token of its
/// own, and Lunport's data folder. The named folders are not profiles until a test saves them.
pub(crate) struct Computer {
    root: tempfile::TempDir,
}

impl Computer {
    pub(crate) fn new(folders: &[&str]) -> Computer {
        let computer = Computer { root: tempfile::tempdir().unwrap() };
        for folder in folders {
            computer.sign_in(folder, OPS);
        }
        computer
    }

    pub(crate) fn dir(&self, folder: &str) -> PathBuf {
        self.root.path().join(folder)
    }

    pub(crate) fn sign_in(&self, folder: &str, account: &str) {
        let dir = self.dir(folder);
        std::fs::create_dir_all(dir.join("configurations")).unwrap();
        std::fs::write(dir.join("active_config"), "default").unwrap();
        std::fs::write(dir.join("configurations/config_default"), format!("[core]\naccount = {account}\n")).unwrap();
        let path = auth::legacy_credentials_path(&dir, account);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, credentials(account, &format!("refresh-{folder}"))).unwrap();
    }

    pub(crate) fn profiles(&self) -> Profiles {
        Profiles::at(self.dir("default"), None, Some(&self.dir("data")))
    }

    fn file(&self) -> PathBuf {
        self.dir("data").join(FILE)
    }
}

fn credentials(account: &str, refresh_token: &str) -> String {
    serde_json::json!({
        "type": "authorized_user", "account": account, "client_id": "cid", "client_secret": "secret", "refresh_token": refresh_token,
    })
    .to_string()
}

/// Google's token endpoint (`/token`), answering the refresh token of each folder with an access token that names the folder.
pub(crate) fn token_service(server: &mut mockito::Server, folders: &[&str]) -> Vec<mockito::Mock> {
    folders
        .iter()
        .map(|folder| {
            server
                .mock("POST", "/token")
                .match_body(mockito::Matcher::UrlEncoded("refresh_token".into(), format!("refresh-{folder}")))
                .with_body(serde_json::json!({"access_token": format!("access-{folder}"), "expires_in": 3599}).to_string())
                .create()
        })
        .collect()
}

pub(crate) fn ops(profile: Option<&str>) -> GoogleIdentity {
    GoogleIdentity::new(profile, Some(OPS))
}

#[test]
fn a_profile_is_a_name_and_a_folder_and_nothing_in_the_folder_is_touched() {
    let computer = Computer::new(&["default", "acme", "other"]);
    let profiles = computer.profiles();
    assert_eq!(profiles.named().unwrap(), []);
    let before = std::fs::read(auth::legacy_credentials_path(&computer.dir("acme"), OPS)).unwrap();

    profiles.save("Acme", &computer.dir("acme"), false).unwrap();
    assert_eq!(profiles.named().unwrap(), [Profile { name: "Acme".into(), dir: computer.dir("acme") }]);
    assert_eq!(profiles.dir(Some("Acme")).unwrap(), computer.dir("acme"));
    assert_eq!(profiles.dir(None).unwrap(), computer.dir("default"));
    // A name is exact: a record's profile is never taken for one that only looks like it.
    assert_eq!(profiles.dir(Some("acme")), Err(AuthError::ProfileNotSetUp { profile: "acme".into() }));

    // A new profile does not take another's name, and a change of folder does not make a profile.
    assert!(profiles.save("Acme", &computer.dir("other"), false).unwrap_err().contains("already has a profile named Acme"));
    assert!(profiles.save("Other", &computer.dir("other"), true).is_err());
    assert_eq!(profiles.dir(Some("Acme")).unwrap(), computer.dir("acme"));
    profiles.save("Acme", &computer.dir("other"), true).unwrap();
    assert_eq!(profiles.dir(Some("Acme")).unwrap(), computer.dir("other"));

    profiles.remove("Acme").unwrap();
    assert_eq!(profiles.dir(Some("Acme")), Err(AuthError::ProfileNotSetUp { profile: "Acme".into() }));
    assert_eq!(std::fs::read(auth::legacy_credentials_path(&computer.dir("acme"), OPS)).unwrap(), before);
    let saved = std::fs::read_to_string(computer.file()).unwrap();
    assert!(!saved.contains("refresh") && !saved.contains(OPS), "the file holds names and folders only: {saved}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(computer.file()).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn names_and_folders_that_cannot_be_used_are_refused() {
    let computer = Computer::new(&["default", "acme"]);
    let profiles = computer.profiles();
    let acme = computer.dir("acme");
    let long = "a".repeat(MAX_NAME_CHARS + 1);
    for name in ["", " acme", "acme ", "ac\nme", "ac\u{200b}me", "ac\u{202e}me", "ac\u{061c}me", "Default", "default", long.as_str()] {
        assert!(profiles.save(name, &acme, false).is_err(), "{name:?}");
        assert!(validate_name(name).is_err(), "{name:?}");
    }
    assert!(validate_name(&"a".repeat(MAX_NAME_CHARS)).is_ok() && validate_name("Acme 生產").is_ok());
    assert!(profiles.save("acme", Path::new("acme"), false).is_err(), "a relative folder depends on where Lunport was started");
    assert!(profiles.save("acme", &computer.dir("gone"), false).is_err());
    assert!(!computer.file().exists());
}

#[test]
fn a_reviewed_change_is_made_only_while_the_profile_is_as_it_was_shown() {
    let computer = Computer::new(&["default", "acme", "other"]);
    let profiles = computer.profiles();
    let (acme, other) = (computer.dir("acme"), computer.dir("other"));
    assert_eq!(profiles.check("acme", &acme), Ok(None));
    assert!(profiles.check("default", &acme).is_err() && profiles.check("acme", Path::new("acme")).is_err() && profiles.check("acme", &computer.dir("gone")).is_err());
    assert!(!computer.file().exists(), "a check saves nothing");

    profiles.change("acme", None, Some(&acme)).unwrap();
    assert_eq!(profiles.check("acme", &other), Ok(Some(acme.clone())));
    // What it stands for now is another folder, or none, than the one the change was shown with.
    for before in [None, Some(other.as_path())] {
        assert!(profiles.change("acme", before, Some(&other)).is_err());
        assert!(profiles.change("acme", before, None).is_err());
    }
    assert!(profiles.change("other", Some(&other), None).is_err());
    assert_eq!(profiles.named().unwrap(), [Profile { name: "acme".into(), dir: acme.clone() }]);
    // The folder that is to replace it went away meanwhile.
    assert!(profiles.change("acme", Some(&acme), Some(&computer.dir("gone"))).is_err());

    profiles.change("acme", Some(&acme), Some(&other)).unwrap();
    assert_eq!(profiles.dir(Some("acme")).unwrap(), other);
    profiles.change("acme", Some(&other), None).unwrap();
    assert_eq!(profiles.named().unwrap(), []);

    // A full list takes no more, and a profile in it can still have another folder.
    for index in 0..MAX_PROFILES {
        profiles.change(&format!("profile-{index}"), None, Some(&acme)).unwrap();
    }
    assert!(profiles.check("acme", &acme).is_err() && profiles.change("acme", None, Some(&acme)).is_err());
    assert_eq!(profiles.check("profile-0", &other), Ok(Some(acme.clone())));
    profiles.change("profile-0", Some(&acme), Some(&other)).unwrap();
}

#[test]
fn a_profile_that_cannot_be_used_is_an_error_and_never_the_default_one() {
    let computer = Computer::new(&["default", "acme"]);
    let mut server = mockito::Server::new();
    let nothing = server.mock("POST", "/token").expect(0).create();
    let store = FileStore::over(computer.profiles(), &format!("{}/token", server.url()));

    let error = store.access_token(&ops(Some("acme"))).unwrap_err();
    assert_eq!(error, AuthError::ProfileNotSetUp { profile: "acme".into() });
    assert!(!error.is_retryable() && error.to_string().contains("choose its gcloud folder"), "{error}");

    computer.profiles().save("acme", &computer.dir("acme"), false).unwrap();
    std::fs::rename(computer.dir("acme"), computer.dir("moved")).unwrap();
    let error = store.access_token(&ops(Some("acme"))).unwrap_err();
    assert_eq!(error, AuthError::ProfileFolderMissing { profile: "acme".into() });
    assert!(!error.is_retryable() && !error.to_string().contains(computer.root.path().to_str().unwrap()), "{error}");

    // The folder is there again, without this account's sign-in: the sentence names the profile, not a command that acts on another.
    std::fs::create_dir(computer.dir("acme")).unwrap();
    let error = store.access_token(&ops(Some("acme"))).unwrap_err();
    assert!(!error.is_retryable());
    assert!(error.to_string().contains("not signed in to the Google Cloud profile “acme”") && !error.to_string().contains("gcloud auth login"), "{error}");
    nothing.assert();
}

#[test]
fn what_is_wrong_with_a_profiles_credentials_never_names_its_folder_or_a_secret() {
    let computer = Computer::new(&["default", "acme"]);
    computer.profiles().save("acme", &computer.dir("acme"), false).unwrap();
    let store = FileStore::over(computer.profiles(), "http://127.0.0.1:1/token");
    let active = || GoogleIdentity::new(Some("acme"), None);
    let sign_in = auth::legacy_credentials_path(&computer.dir("acme"), OPS);
    let without_account = credentials(OPS, "refresh-acme").replace(&format!(r#""account":"{OPS}","#), "");
    let service_account = r#"{"type":"service_account","private_key":"refresh-acme"}"#.to_string();

    let refused = |who: GoogleIdentity, text: Option<&str>| {
        match text {
            Some(text) => std::fs::write(&sign_in, text).unwrap(),
            None => std::fs::remove_file(&sign_in).unwrap(),
        }
        let error = store.access_token(&who).unwrap_err();
        let said = error.to_string();
        assert!(said.contains("“acme”"), "{said}");
        assert!(!said.contains(computer.root.path().to_str().unwrap()), "{said}");
        assert!(!said.contains("refresh-acme") && !said.contains("gcloud auth login"), "{said}");
        assert!(!error.is_retryable(), "{said}");
        error.cause().clone()
    };
    assert!(matches!(refused(ops(Some("acme")), Some("not json refresh-acme")), AuthError::Malformed { .. }));
    assert!(matches!(refused(ops(Some("acme")), Some(&service_account)), AuthError::Unsupported { .. }));
    assert!(matches!(refused(active(), Some(&without_account)), AuthError::NoAccount { .. }));
    assert!(matches!(refused(ops(Some("acme")), None), AuthError::NoCredentials { account: Some(_), .. }));
    std::fs::remove_file(computer.dir("acme").join("active_config")).unwrap();
    let nobody = store.access_token(&active()).unwrap_err();
    assert!(matches!(nobody.cause(), AuthError::NoCredentials { account: None, .. }));
    assert!(!nobody.to_string().contains(computer.root.path().to_str().unwrap()), "{nobody}");
}

#[test]
fn a_file_lunport_cannot_read_stops_named_profiles_and_is_not_overwritten() {
    let computer = Computer::new(&["default", "acme"]);
    let profiles = computer.profiles();
    std::fs::create_dir(computer.dir("data")).unwrap();
    for text in [
        "not json".to_string(),
        r#"{"schema":2,"profiles":{}}"#.to_string(),
        r#"{"schema":1,"profiles":{"acme":"relative"}}"#.to_string(),
        format!(r#"{{"schema":1,"profiles":{{"default":{}}}}}"#, serde_json::json!(computer.dir("acme"))),
    ] {
        std::fs::write(computer.file(), &text).unwrap();
        assert_eq!(profiles.dir(Some("acme")), Err(AuthError::ProfilesUnreadable), "{text}");
        assert!(profiles.save("acme", &computer.dir("acme"), false).is_err());
        assert!(profiles.remove("acme").is_err());
        assert_eq!(std::fs::read_to_string(computer.file()).unwrap(), text);
        // What needs no named profile goes on.
        assert_eq!(profiles.dir(None).unwrap(), computer.dir("default"));
    }
}

#[test]
fn a_sign_in_is_the_folder_and_the_account_in_it() {
    let computer = Computer::new(&["default", "acme"]);
    computer.sign_in("acme", "frank@example.com");
    let profiles = computer.profiles();
    profiles.save("acme", &computer.dir("acme"), false).unwrap();
    let signed_in = |who: &GoogleIdentity| profiles.sign_in(who).unwrap();

    assert_eq!(signed_in(&GoogleIdentity::default()), SignIn { dir: computer.dir("default"), account: Some(OPS.into()) });
    assert_eq!(signed_in(&GoogleIdentity::new(Some("acme"), None)), SignIn { dir: computer.dir("acme"), account: Some("frank@example.com".into()) });
    assert_ne!(signed_in(&ops(None)), signed_in(&ops(Some("acme"))), "one email, two sign-ins");
    assert_eq!(signed_in(&ops(None)), signed_in(&GoogleIdentity::default()), "a named account is what the active one stands for");
    let before = signed_in(&ops(Some("acme")));
    profiles.save("acme", &computer.dir("default"), true).unwrap();
    assert_ne!(signed_in(&ops(Some("acme"))), before, "another folder is another sign-in");
}

#[test]
fn one_email_signed_in_under_two_profiles_has_a_token_of_each_at_the_same_time() {
    let computer = Computer::new(&["default", "acme"]);
    computer.profiles().save("acme", &computer.dir("acme"), false).unwrap();
    let mut server = mockito::Server::new();
    let answers = token_service(&mut server, &["default", "acme"]);
    let store = Arc::new(FileStore::over(computer.profiles(), &format!("{}/token", server.url())));

    let start = Arc::new(Barrier::new(8));
    let routes: Vec<_> = (0..8)
        .map(|index| {
            let (store, start) = (Arc::clone(&store), Arc::clone(&start));
            let (who, token) = if index % 2 == 0 { (ops(None), "access-default") } else { (ops(Some("acme")), "access-acme") };
            std::thread::spawn(move || {
                start.wait();
                for _ in 0..5 {
                    let answer = store.access_token(&who).unwrap();
                    assert_eq!((answer.value.as_str(), answer.account.as_str()), (token, OPS));
                }
            })
        })
        .collect();
    for route in routes {
        route.join().unwrap();
    }
    drop(answers);

    // The tokens are kept apart too: with no endpoint left to ask, each profile still has its own.
    assert_eq!(store.access_token(&ops(Some("acme"))).unwrap().value.as_str(), "access-acme");
    assert_eq!(store.access_token(&ops(None)).unwrap().value.as_str(), "access-default");
}

#[test]
fn a_token_kept_for_a_folder_is_not_used_once_the_profile_is_another_folder() {
    let computer = Computer::new(&["default", "acme", "other"]);
    let profiles = computer.profiles();
    profiles.save("acme", &computer.dir("acme"), false).unwrap();
    let mut server = mockito::Server::new();
    let _answers = token_service(&mut server, &["acme", "other"]);
    let store = FileStore::over(profiles.clone(), &format!("{}/token", server.url()));
    assert_eq!(store.access_token(&ops(Some("acme"))).unwrap().value.as_str(), "access-acme");

    profiles.save("acme", &computer.dir("other"), true).unwrap();
    assert_eq!(store.access_token(&ops(Some("acme"))).unwrap().value.as_str(), "access-other");
    profiles.remove("acme").unwrap();
    assert!(matches!(store.access_token(&ops(Some("acme"))), Err(AuthError::ProfileNotSetUp { .. })), "a token kept from before is not used");
}

#[test]
fn the_application_credentials_override_stands_in_for_the_default_profile_alone() {
    let computer = Computer::new(&["default", "acme"]);
    // No active account in either folder, so that the application default credentials decide.
    for folder in ["default", "acme"] {
        std::fs::remove_file(computer.dir(folder).join("active_config")).unwrap();
    }
    let overriding = computer.dir("override.json");
    std::fs::write(&overriding, credentials("frank@example.com", "refresh-override")).unwrap();
    std::fs::write(computer.dir("acme").join("application_default_credentials.json"), credentials(OPS, "refresh-acme")).unwrap();
    let profiles = Profiles::at(computer.dir("default"), Some(overriding), Some(&computer.dir("data")));
    profiles.save("acme", &computer.dir("acme"), false).unwrap();
    let mut server = mockito::Server::new();
    let _answers = token_service(&mut server, &["override", "acme"]);
    let store = FileStore::over(profiles, &format!("{}/token", server.url()));
    assert_eq!(store.access_token(&GoogleIdentity::default()).unwrap().account, "frank@example.com");
    assert_eq!(store.access_token(&GoogleIdentity::new(Some("acme"), None)).unwrap().account, OPS);
    std::fs::remove_file(computer.dir("acme").join("application_default_credentials.json")).unwrap();
    assert!(store.access_token(&GoogleIdentity::new(Some("acme"), None)).is_err(), "never the override's account");
}
