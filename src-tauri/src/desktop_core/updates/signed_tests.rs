use super::feed::*;
use super::{Channel, Package};
use semver::Version;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

// Public verification material for the inert payload, using the release signature format.
const PAYLOAD: &[u8] = b"Lunport updater test payload\n";
const PUBLIC_KEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDYxMURFNUZBODMyNzFDRkMKUldUOEhDZUQrdVVkWWZ3amtMcmg0UmdidWVjbHoxNlo0S244VDIwdStEb3IvWWVUQkJNUm1TYWcK";
const SIGNATURE: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVUOEhDZUQrdVVkWVJEWU4yN0x3TEMvVTFXVXROQ3BFcE5hOFlIYVlJaXRUbDlFN0Vrck5ldlE4TnY5T0ZkT1BPY0FFYmtrOXByM0ltaW5tcU5malY2RHU3TER3alBiMkFZPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk2MjMzNjk4CWZpbGU6ZGVza3RvcC1maXh0dXJlClBoZGUwRnB3SGQ4UEhVMTA4bm16K2U2cWJCSFB6VE5NYzhuOVVMOGFnZnhqM2M4SkZwR3RmenU0VUxIYVEzYVk3VURmNzhkSHoxOEhWSkNUZjJpeUJRPT0K";

fn asset(path: &str) -> serde_json::Value {
    serde_json::json!({ "url": format!("https://example.com/{path}"), "signature": SIGNATURE })
}

#[test]
fn the_manifest_prefers_an_installer_alias_and_only_accepts_matching_fallbacks() {
    let manifest = serde_json::json!({
        "version": "2.3.0",
        "platforms": {
            "windows-x86_64": asset("Lunport.msi"),
            "windows-x86_64-nsis": asset("Lunport-setup.exe"),
            "linux-aarch64": asset("Lunport.AppImage"),
            "linux-aarch64-deb": asset("Lunport.deb"),
            "darwin-universal": asset("Lunport.app.tar.gz"),
        }
    });
    let current = Version::parse("2.2.0").unwrap();
    for (package, arch, path) in [
        (Package::Nsis, "x86_64", "/Lunport-setup.exe"),
        (Package::Msi, "x86_64", "/Lunport.msi"),
        (Package::AppImage, "aarch64", "/Lunport.AppImage"),
        (Package::Deb, "aarch64", "/Lunport.deb"),
        (Package::MacApp, "aarch64", "/Lunport.app.tar.gz"),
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
        let mut manifest = asset("Lunport.AppImage");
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
    let mut manifest = asset("Lunport.AppImage");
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
    for bad in [
        "file:///private/Lunport.msi",
        "http://example.com/Lunport.msi",
        "https://example.com/Lunport-setup.exe",
        "https://user@example.com/Lunport.msi",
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

#[test]
fn a_bad_primary_manifest_falls_back_to_the_direct_endpoint() {
    let mut body = asset("Lunport.AppImage");
    body["version"] = "2.3.0-2".into();
    let body = body.to_string();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for (path, response) in [("/primary", "not JSON"), ("/direct", body.as_str())] {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = String::new();
            BufReader::new(&socket).read_line(&mut request).unwrap();
            assert!(request.starts_with(&format!("GET {path} ")));
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{response}",
                response.len()
            )
            .unwrap();
        }
    });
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
    );
    assert_eq!(result.unwrap().unwrap().offer.version, "2.3.0-2");
    server.join().unwrap();
}

#[test]
fn the_published_signature_format_authenticates_exact_payload_bytes() {
    assert!(verify_signature(PAYLOAD, SIGNATURE, PUBLIC_KEY).is_ok());
    assert!(verify_signature(b"modified payload", SIGNATURE, PUBLIC_KEY).is_err());
    assert!(verify_signature(PAYLOAD, "invalid signature", PUBLIC_KEY).is_err());
    assert!(verify_signature(PAYLOAD, SIGNATURE, "wrong key").is_err());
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
