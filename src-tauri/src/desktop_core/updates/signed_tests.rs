use super::feed::*;
use super::{Channel, Package};
use semver::Version;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

// Public verification material for the inert payload, using the release signature format.
const PAYLOAD: &[u8] = b"Lunport updater test payload\n";
const PUBLIC_KEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDYxMURFNUZBODMyNzFDRkMKUldUOEhDZUQrdVVkWWZ3amtMcmg0UmdidWVjbHoxNlo0S244VDIwdStEb3IvWWVUQkJNUm1TYWcK";
const SIGNATURE: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVUOEhDZUQrdVVkWVJEWU4yN0x3TEMvVTFXVXROQ3BFcE5hOFlIYVlJaXRUbDlFN0Vrck5ldlE4TnY5T0ZkT1BPY0FFYmtrOXByM0ltaW5tcU5malY2RHU3TER3alBiMkFZPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk2MjMzNjk4CWZpbGU6ZGVza3RvcC1maXh0dXJlClBoZGUwRnB3SGQ4UEhVMTA4bm16K2U2cWJCSFB6VE5NYzhuOVVMOGFnZnhqM2M4SkZwR3RmenU0VUxIYVEzYVk3VURmNzhkSHoxOEhWSkNUZjJpeUJRPT0K";

// The same payload signed by another test key for the release file its signed comment names,
// `file:Lunport_2.3.0_amd64.AppImage`, as published signatures are.
const NAMED_KEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDkwMTYxNUQ4RUUwRTIxQ0EKUldUS0lRN3UyQlVXa0xFUDRiUHZrL2RkSWp1N3hVc1dBWFVjNFlTcXF3TUJLMlV3VnBaUUR5RUUK";
const NAMED_SIGNATURE: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIGEgdGVzdCBrZXkKUlVUS0lRN3UyQlVXa1BCVWV2L2REcnk5eVR6aHk4TGh3TVRKcXhuOVFJMmd0bUZLK0NOZUlCQnVsOHpLR3VINGFIcDFrRG9iRFN5WUxwR3lCV3NNUmtPWng3UDgzODNJeFE0PQp0cnVzdGVkIGNvbW1lbnQ6IGZpbGU6THVucG9ydF8yLjMuMF9hbWQ2NC5BcHBJbWFnZQplUDJmSG5vODk5YmxjblJVaExCWm4rOUhzMTlGQ3V3Q09OME9FSGxiVHR0NnZPaDBocW5aSDFVRDcxWGFWM2xlSmhJKzF0WkE2dlJSUFVPbHkyM3BBZz09Cg==";

fn asset(path: &str) -> serde_json::Value {
    serde_json::json!({ "url": format!("https://example.com/{path}"), "signature": SIGNATURE })
}

#[test]
fn the_manifest_prefers_an_installer_alias_and_only_accepts_matching_fallbacks() {
    let manifest = serde_json::json!({
        "version": "2.3.0",
        "platforms": {
            "windows-x86_64": asset("Lunport_2.3.0_x64_en-US.msi"),
            "windows-x86_64-nsis": asset("Lunport_2.3.0_x64-setup.exe"),
            "linux-aarch64": asset("Lunport_2.3.0_aarch64.AppImage"),
            "linux-aarch64-deb": asset("Lunport_2.3.0_arm64.deb"),
            "darwin-universal": asset("Lunport_2.3.0_universal.app.tar.gz"),
        }
    });
    let current = Version::parse("2.2.0").unwrap();
    for (package, arch, path) in [
        (Package::Nsis, "x86_64", "/Lunport_2.3.0_x64-setup.exe"),
        (Package::Msi, "x86_64", "/Lunport_2.3.0_x64_en-US.msi"),
        (Package::AppImage, "aarch64", "/Lunport_2.3.0_aarch64.AppImage"),
        (Package::Deb, "aarch64", "/Lunport_2.3.0_arm64.deb"),
        (Package::MacApp, "aarch64", "/Lunport_2.3.0_universal.app.tar.gz"),
    ] {
        let update = parse_manifest(&manifest.to_string().into_bytes(), &current, package, arch)
            .unwrap()
            .unwrap();
        assert_eq!(update.url.path(), path);
    }
    assert!(parse_manifest(
        manifest.to_string().as_bytes(),
        &current,
        Package::Rpm,
        "aarch64"
    )
    .is_err());
}

#[test]
fn manifest_versions_must_outsort_the_running_app() {
    let current = Version::parse("2.3.0-2").unwrap();
    for (offered, newer) in [
        ("v2.3.0-10", true),
        ("2.3.0", true),
        ("2.3.0-2", false),
        ("2.3.0-2+rebuild.1", false),
        ("2.3.0-1", false),
        ("2.2.0", false),
    ] {
        let mut manifest = asset(&format!("Lunport_{}_amd64.AppImage", offered.trim_start_matches('v')));
        manifest["version"] = offered.into();
        assert_eq!(
            parse_manifest(
                manifest.to_string().as_bytes(),
                &current,
                Package::AppImage,
                "x86_64"
            )
            .unwrap()
            .is_some(),
            newer,
            "{offered}"
        );
    }
    let mut manifest = asset("Lunport_2.x_amd64.AppImage");
    manifest["version"] = "2.x".into();
    assert!(parse_manifest(
        manifest.to_string().as_bytes(),
        &current,
        Package::AppImage,
        "x86_64"
    )
    .is_err());
}

#[test]
fn a_file_url_or_wrong_package_alias_is_rejected() {
    let manifest = |url: &str| {
        serde_json::json!({
            "version": "2.3.0",
            "platforms": { "windows-x86_64-msi": { "url": url, "signature": SIGNATURE } }
        })
        .to_string()
    };
    let current = Version::parse("2.2.0").unwrap();
    assert!(parse_manifest(
        manifest("https://example.com/Lunport_2.3.0_x64_en-US.msi").as_bytes(),
        &current,
        Package::Msi,
        "x86_64"
    )
    .unwrap()
    .is_some());
    for bad in [
        "file:///private/Lunport_2.3.0_x64_en-US.msi",
        "http://example.com/Lunport_2.3.0_x64_en-US.msi",
        "https://example.com/Lunport_2.3.0_x64-setup.exe",
        "https://user@example.com/Lunport_2.3.0_x64_en-US.msi",
    ] {
        assert!(
            parse_manifest(manifest(bad).as_bytes(), &current, Package::Msi, "x86_64").is_err(),
            "{bad}"
        );
    }
}

#[test]
fn stable_and_beta_each_have_their_own_direct_fallback() {
    assert_eq!(
        endpoints(Channel::Stable),
        [
            "https://lunport.ysya.dev/update/stable.json",
            "https://github.com/ysya/lunport/releases/latest/download/latest.json",
        ]
    );
    assert_eq!(
        endpoints(Channel::Beta),
        [
            "https://lunport.ysya.dev/update/beta.json",
            "https://github.com/ysya/lunport/releases/download/updater-beta/latest.json",
        ]
    );
}

/// Answers one lookup's requests in order, each with its status line and body, and reports the
/// path each request asked for.
fn feed(answers: Vec<(&'static str, String)>) -> (String, std::sync::mpsc::Receiver<String>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let (asked, seen) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for (status, body) in answers {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            let mut request = String::new();
            if BufReader::new(&socket).read_line(&mut request).is_err() {
                return;
            }
            let _ = asked.send(request.split(' ').nth(1).unwrap_or_default().to_string());
            let _ = write!(
                socket,
                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (root, seen)
}
/// A manifest offering `version` as the AppImage its release would publish.
fn offering(version: &str) -> String {
    let mut body = asset(&format!("Lunport_{version}_amd64.AppImage"));
    body["version"] = version.into();
    body.to_string()
}
/// What a 2.2.0 AppImage on `channel` is offered by a primary and a direct endpoint, both of
/// which it has to ask.
fn looked_up(
    channel: Channel,
    primary: (&'static str, String),
    direct: (&'static str, String),
) -> Result<Option<String>, String> {
    let (root, asked) = feed(vec![primary, direct]);
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap();
    let result = lookup(
        &client,
        &[&format!("{root}/primary"), &format!("{root}/direct")],
        &Version::parse("2.2.0").unwrap(),
        Package::AppImage,
        "x86_64",
        channel,
    );
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), ["/primary", "/direct"]);
    result.map(|update| update.map(|update| update.offer.version))
}
const OK: &str = "200 OK";
const NOTHING: &str = "204 No Content";

#[test]
fn a_bad_primary_manifest_falls_back_to_the_direct_endpoint() {
    assert_eq!(
        looked_up(Channel::Beta, (OK, "not JSON".into()), (OK, offering("2.3.0-2"))),
        Ok(Some("2.3.0-2".into()))
    );
}

#[test]
fn an_endpoint_with_nothing_newer_does_not_hide_the_other_endpoints_update() {
    assert_eq!(
        looked_up(Channel::Stable, (NOTHING, String::new()), (OK, offering("2.3.0"))),
        Ok(Some("2.3.0".into()))
    );
    assert_eq!(
        looked_up(Channel::Stable, (OK, offering("2.2.0")), (OK, offering("2.3.0"))),
        Ok(Some("2.3.0".into()))
    );
}

#[test]
fn the_newest_offer_wins_whichever_endpoint_makes_it() {
    assert_eq!(
        looked_up(Channel::Stable, (OK, offering("2.3.0")), (OK, offering("2.4.0"))),
        Ok(Some("2.4.0".into()))
    );
    assert_eq!(
        looked_up(Channel::Stable, (OK, offering("2.4.0")), (OK, offering("2.3.0"))),
        Ok(Some("2.4.0".into()))
    );
}

#[test]
fn nothing_is_offered_when_an_endpoint_answers_and_none_has_anything_newer() {
    assert_eq!(looked_up(Channel::Stable, (NOTHING, String::new()), (NOTHING, String::new())), Ok(None));
    assert_eq!(
        looked_up(Channel::Stable, ("500 Internal Server Error", String::new()), (OK, offering("2.2.0"))),
        Ok(None)
    );
}

#[test]
fn a_lookup_no_endpoint_answers_is_an_error() {
    let down = || ("500 Internal Server Error", String::new());
    assert!(looked_up(Channel::Stable, down(), down()).is_err());
    assert!(looked_up(Channel::Stable, (OK, "not JSON".into()), down()).is_err());
}

#[test]
fn the_stable_channel_takes_no_prerelease() {
    assert_eq!(
        looked_up(Channel::Stable, (OK, offering("2.3.0-2")), (NOTHING, String::new())),
        Ok(None)
    );
    assert_eq!(
        looked_up(Channel::Stable, (OK, offering("2.3.0-2")), (OK, offering("2.3.0"))),
        Ok(Some("2.3.0".into()))
    );
    assert_eq!(
        looked_up(Channel::Beta, (OK, offering("2.3.0-2")), (NOTHING, String::new())),
        Ok(Some("2.3.0-2".into()))
    );
}

#[test]
fn an_offer_is_refused_when_its_file_name_carries_another_version() {
    let current = Version::parse("2.2.0").unwrap();
    let offer = |version: &str, package: Package, name: &str| {
        let mut manifest = asset(name);
        manifest["version"] = version.into();
        parse_manifest(manifest.to_string().as_bytes(), &current, package, "x86_64")
    };
    assert!(offer("2.3.0", Package::AppImage, "Lunport_2.3.0_amd64.AppImage").unwrap().is_some());
    assert!(offer("9.9.9", Package::AppImage, "Lunport_2.3.0_amd64.AppImage").is_err());
    assert!(offer("2.3.0", Package::AppImage, "Lunport.AppImage").is_err());
    assert!(offer("2.5.0-6", Package::Nsis, "Lunport_2.5.0-6_x64-setup.exe").unwrap().is_some());
    assert!(offer("2.5.0", Package::Nsis, "Lunport_2.5.0-6_x64-setup.exe").is_err());
    assert!(offer("2.5.0", Package::Rpm, "Lunport-2.5.0-1.x86_64.rpm").unwrap().is_some());
    assert!(offer("2.5.0-6", Package::Rpm, "Lunport-2.5.0-6-1.x86_64.rpm").unwrap().is_some());
    assert!(offer("2.5.0", Package::Rpm, "Lunport-2.5.0-6-1.x86_64.rpm").is_err());
}

#[test]
fn a_signature_is_only_good_for_the_file_it_names() {
    let update = |name: &str, version: &str, signature: &str| Update {
        offer: super::Offer {
            version: version.into(),
            notes: String::new(),
        },
        url: format!("https://example.com/{name}").parse().unwrap(),
        signature: signature.into(),
    };
    let named = update("Lunport_2.3.0_amd64.AppImage", "2.3.0", NAMED_SIGNATURE);
    assert!(verify_release(PAYLOAD, &named, NAMED_KEY).is_ok());
    assert!(verify_release(b"modified payload", &named, NAMED_KEY).is_err());
    // The same bytes with their own signature, offered as a newer release under its name.
    let renamed = update("Lunport_9.9.9_amd64.AppImage", "9.9.9", NAMED_SIGNATURE);
    assert!(verify_release(PAYLOAD, &renamed, NAMED_KEY).is_err());
    // A signature made for another file does not vouch for this one.
    let other = update("Lunport_2.3.0_amd64.AppImage", "2.3.0", SIGNATURE);
    assert!(verify_release(PAYLOAD, &other, PUBLIC_KEY).is_err());
}

#[test]
fn the_published_signature_format_authenticates_exact_payload_bytes() {
    // This fixture's signed comment names its file after a timestamp, as older signatures do.
    let fixture = |signature: &str| Update {
        offer: super::Offer {
            version: "2.3.0".into(),
            notes: String::new(),
        },
        url: "https://example.com/desktop-fixture".parse().unwrap(),
        signature: signature.into(),
    };
    assert!(verify_release(PAYLOAD, &fixture(SIGNATURE), PUBLIC_KEY).is_ok());
    assert!(verify_release(b"modified payload", &fixture(SIGNATURE), PUBLIC_KEY).is_err());
    assert!(verify_release(PAYLOAD, &fixture("invalid signature"), PUBLIC_KEY).is_err());
    assert!(verify_release(PAYLOAD, &fixture(SIGNATURE), "wrong key").is_err());
}

#[test]
fn staging_rejects_changed_versions_before_contacting_the_payload_server() {
    let update = Update {
        offer: super::Offer {
            version: "2.3.0-2".into(),
            notes: String::new(),
        },
        url: "https://example.com/Lunport.AppImage".parse().unwrap(),
        signature: SIGNATURE.into(),
    };
    // A false version must fail before the request can fail for any transport reason.
    let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .build()
        .unwrap();
    assert_eq!(
        verified_download(&client, &update, "2.3.0-1", Package::AppImage).unwrap_err(),
        "The update changed. Check for updates again."
    );
}
