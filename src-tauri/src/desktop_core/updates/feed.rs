use super::{Channel, Offer, Package};
use base64::{engine::general_purpose::STANDARD, Engine};
use minisign_verify::{PublicKey, Signature};
use reqwest::blocking::{Client, Response};
use reqwest::{header::ACCEPT, StatusCode, Url};
use semver::Version;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::Read;
use std::time::Duration;

const PUBLIC_KEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDdEMkUwQUEzMzNDNTA3QzMKUldUREI4VXpvd291ZlJQU1FKcmt1MlpiZW9nQ1N3NjIyNUJwSlV2RjV0dWJ2UUtQdmV5UUEvdGIK";
const CHECK_ERROR: &str = "Could not check the selected update channel.";
const DOWNLOAD_ERROR: &str = "The update could not be downloaded and verified.";
const MANIFEST_LIMIT: u64 = 1024 * 1024;
const PACKAGE_LIMIT: u64 = 512 * 1024 * 1024;

pub(super) fn endpoints(channel: Channel) -> [&'static str; 2] {
    match channel {
        Channel::Stable => [
            "https://lunport.ysya.dev/update/stable.json",
            "https://github.com/ysya/lunport/releases/latest/download/latest.json",
        ],
        Channel::Beta => [
            "https://lunport.ysya.dev/update/beta.json",
            "https://github.com/ysya/lunport/releases/download/updater-beta/latest.json",
        ],
    }
}

pub(super) fn client() -> Result<Client, String> {
    Client::builder()
        .https_only(true)
        .user_agent(concat!("Lunport/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(90))
        .build()
        .map_err(|_| CHECK_ERROR.into())
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(alias = "name")]
    version: String,
    notes: Option<String>,
    platforms: Option<HashMap<String, Asset>>,
    url: Option<String>,
    signature: Option<String>,
}

#[derive(Deserialize)]
struct Asset {
    url: String,
    signature: String,
}

#[derive(Debug)]
pub(super) struct Update {
    pub(super) offer: Offer,
    pub(super) url: Url,
    pub(super) signature: String,
}

/// The release file a download address names: its last segment.
fn file_name(url: &Url) -> Option<&str> {
    url.path_segments()?.next_back().filter(|name| !name.is_empty())
}

/// The version a release file's name carries: 2.4.0 for `Lunport_2.4.0_amd64.deb`, and 2.5.0-6
/// for `Lunport-2.5.0-6-1.x86_64.rpm`, where an RPM's own release number follows the version.
fn named_version(name: &str, package: Package) -> Option<Version> {
    let version = match package {
        Package::Rpm => name.split_once('-')?.1.rsplit_once('-')?.0,
        _ => name.split('_').nth(1)?,
    };
    Version::parse(version).ok()
}

pub(super) fn parse_manifest(
    bytes: &[u8],
    current: &Version,
    package: Package,
    arch: &str,
) -> Result<Option<Update>, String> {
    let manifest: Manifest = serde_json::from_slice(bytes).map_err(|_| CHECK_ERROR)?;
    let version =
        Version::parse(manifest.version.trim_start_matches('v')).map_err(|_| CHECK_ERROR)?;
    if !version.cmp_precedence(current).is_gt() {
        return Ok(None);
    }
    let asset = match manifest.platforms {
        Some(mut platforms) => package
            .targets(arch)
            .into_iter()
            .find_map(|alias| platforms.remove(&alias))
            .ok_or(CHECK_ERROR)?,
        None => Asset {
            url: manifest.url.ok_or(CHECK_ERROR)?,
            signature: manifest.signature.ok_or(CHECK_ERROR)?,
        },
    };
    let url = Url::parse(&asset.url).map_err(|_| CHECK_ERROR)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !package.matches_url(&url)
        // The file offered has to be the release the manifest says it is. Its signature is
        // made for that file name, so an older release cannot be offered as a newer one.
        || file_name(&url).and_then(|name| named_version(name, package)).as_ref() != Some(&version)
        || decode_signature(&asset.signature).is_err()
    {
        return Err(CHECK_ERROR.into());
    }
    Ok(Some(Update {
        offer: Offer {
            version: version.to_string(),
            notes: manifest
                .notes
                .unwrap_or_default()
                .chars()
                .take(8192)
                .collect(),
        },
        url,
        signature: asset.signature,
    }))
}

pub(super) fn lookup(
    client: &Client,
    endpoints: &[&str],
    current: &Version,
    package: Package,
    arch: &str,
    channel: Channel,
) -> Result<Option<Update>, String> {
    // Every endpoint is asked and the newest offer wins, so an endpoint that answers with
    // nothing, or with an older manifest, cannot hide the update another endpoint has.
    let mut answered = false;
    let mut newest: Option<(Version, Update)> = None;
    for url in endpoints {
        let Ok(response) = client.get(*url).header(ACCEPT, "application/json").send() else {
            continue;
        };
        if response.status() == StatusCode::NO_CONTENT {
            answered = true;
            continue;
        }
        if !response.status().is_success() {
            continue;
        }
        let Ok(offered) = read_limited(response, MANIFEST_LIMIT)
            .and_then(|bytes| parse_manifest(&bytes, current, package, arch))
        else {
            continue;
        };
        let Some(update) = offered else {
            answered = true;
            continue;
        };
        let Ok(version) = Version::parse(&update.offer.version) else {
            continue;
        };
        // Stable publishes no prerelease, so one offered there is not an answer to trust.
        if channel == Channel::Stable && !version.pre.is_empty() {
            continue;
        }
        answered = true;
        if newest
            .as_ref()
            .is_none_or(|(kept, _)| version.cmp_precedence(kept).is_gt())
        {
            newest = Some((version, update));
        }
    }
    if answered {
        Ok(newest.map(|(_, update)| update))
    } else {
        Err(CHECK_ERROR.into())
    }
}

pub(super) fn verified_download(
    client: &Client,
    update: &Update,
    expected: &str,
    package: Package,
) -> Result<Vec<u8>, String> {
    if update.offer.version != expected {
        return Err("The update changed. Check for updates again.".into());
    }
    let response = client
        .get(update.url.clone())
        .header(ACCEPT, "application/octet-stream")
        .send()
        .and_then(Response::error_for_status)
        .map_err(|_| DOWNLOAD_ERROR)?;
    let bytes = read_limited(response, PACKAGE_LIMIT).map_err(|_| DOWNLOAD_ERROR)?;
    verify_release(&bytes, update, PUBLIC_KEY)?;
    if !package.matches_payload(&bytes) {
        return Err(DOWNLOAD_ERROR.into());
    }
    Ok(bytes)
}

fn read_limited(response: Response, limit: u64) -> Result<Vec<u8>, String> {
    if response.content_length().is_some_and(|size| size > limit) {
        return Err("The update response is too large.".into());
    }
    let mut bytes = Vec::new();
    response
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("The update response is too large.".into());
    }
    Ok(bytes)
}

fn decode_text(encoded: &str) -> Result<String, String> {
    let decoded = STANDARD.decode(encoded).map_err(|_| DOWNLOAD_ERROR)?;
    String::from_utf8(decoded).map_err(|_| DOWNLOAD_ERROR.into())
}

fn decode_signature(signature: &str) -> Result<Signature, String> {
    Signature::decode(&decode_text(signature)?).map_err(|_| DOWNLOAD_ERROR.into())
}

/// Checks the bytes against the update's signature, then that the signature was made for the
/// file the update names. A release's signed comment names its file and the file's name carries
/// its version, so a valid signature of an older release does not pass for a newer one.
pub(super) fn verify_release(bytes: &[u8], update: &Update, key: &str) -> Result<(), String> {
    let key = PublicKey::decode(&decode_text(key)?).map_err(|_| DOWNLOAD_ERROR)?;
    let signature = decode_signature(&update.signature)?;
    key.verify(bytes, &signature, true)
        .map_err(|_| DOWNLOAD_ERROR)?;
    let name = file_name(&update.url).ok_or(DOWNLOAD_ERROR)?;
    if !signature
        .trusted_comment()
        .split('\t')
        .any(|field| field.strip_prefix("file:") == Some(name))
    {
        return Err(DOWNLOAD_ERROR.into());
    }
    Ok(())
}
