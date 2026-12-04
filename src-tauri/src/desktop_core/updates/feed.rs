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
) -> Result<Option<Update>, String> {
    for url in endpoints {
        let Ok(response) = client.get(*url).header(ACCEPT, "application/json").send() else {
            continue;
        };
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        if response.status().is_success() {
            if let Ok(result) = read_limited(response, MANIFEST_LIMIT)
                .and_then(|bytes| parse_manifest(&bytes, current, package, arch))
            {
                return Ok(result);
            }
        }
    }
    Err(CHECK_ERROR.into())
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
    verify_signature(&bytes, &update.signature, PUBLIC_KEY)?;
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

pub(super) fn verify_signature(bytes: &[u8], signature: &str, key: &str) -> Result<(), String> {
    let key = PublicKey::decode(&decode_text(key)?).map_err(|_| DOWNLOAD_ERROR)?;
    key.verify(bytes, &decode_signature(signature)?, true)
        .map_err(|_| DOWNLOAD_ERROR.into())
}
