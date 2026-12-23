//! Only the selected profile may supply credentials. Parse the shared files using
//! AWS's parser, but never install the SDK's ambient credentials or endpoints.
mod sso;
#[cfg(test)]
pub(super) mod tests;

pub use sso::Account;
pub(super) use sso::{sso_accounts, sso_roles};

use super::{binding::validate_region, validate_profile, ReadSecret};
use crate::{app_profile, fsutil};
use aws_config::{
    profile::{self, Profile, ProfileSet},
    timeout::TimeoutConfig,
    BehaviorVersion, SdkConfig,
};
use aws_credential_types::{provider::SharedCredentialsProvider, Credentials};
use aws_types::{
    os_shim_internal::{Env, Fs},
    region::Region,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sso::Session;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

const LOCAL: &str = "SSO ";
const UNAVAILABLE: &str = "Choose an AWS profile available on this computer.";
const INVALID: &str = "Check the AWS profile and its credential settings.";
const UNSUPPORTED: &str = "Choose a profile with shared keys or IAM Identity Center credentials.";
const STORAGE: &str = "Could not access the local AWS profile files.";

fn sdk(region: &str) -> SdkConfig {
    SdkConfig::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new(region.to_owned()))
        .timeout_config(
            TimeoutConfig::builder()
                .connect_timeout(Duration::from_secs(10))
                .operation_timeout(Duration::from_secs(30))
                .build(),
        )
        .build()
}

// Freeze the exact identity checked by STS for subsequent requests and signing.
fn authenticated(region: &str, credentials: Credentials) -> SdkConfig {
    sdk(region)
        .into_builder()
        .credentials_provider(SharedCredentialsProvider::new(credentials))
        .build()
}

async fn shared(home: &Path, isolated: bool) -> Result<ProfileSet, String> {
    let home_str = home.to_str().ok_or(STORAGE)?;
    let env = if isolated {
        for name in ["config", "credentials"] {
            fsutil::check_write(&home.join(".aws").join(name)).map_err(|_| STORAGE)?;
        }
        Env::from_slice(&[("HOME", home_str)])
    } else {
        let mut vars = vec![("HOME", home_str)];
        let config = std::env::var("AWS_CONFIG_FILE");
        let keys = std::env::var("AWS_SHARED_CREDENTIALS_FILE");
        if let Ok(path) = &config {
            vars.push(("AWS_CONFIG_FILE", path));
        }
        if let Ok(path) = &keys {
            vars.push(("AWS_SHARED_CREDENTIALS_FILE", path));
        }
        Env::from_slice(&vars)
    };
    profile::load(&Fs::real(), &env, &Default::default(), None)
        .await
        .map_err(|_| INVALID.into())
}

async fn shared_profiles() -> Result<ProfileSet, String> {
    shared(
        &fsutil::home_dir().map_err(|_| STORAGE)?,
        app_profile::CURRENT == app_profile::AppProfile::Development,
    )
    .await
}

#[derive(Serialize, Deserialize)]
struct Assignment {
    start_url: String,
    region: String,
    account_id: String,
    role: String,
}

impl Assignment {
    fn session(&self) -> Result<Session, String> {
        sso::validate_assignment(&self.account_id, &self.role)?;
        Session::new(&self.start_url, &self.region, None)
    }

    // The display name is never a filesystem path. Include the portal scope
    // so switching directories cannot replace another enrollment.
    fn name(&self) -> Result<String, String> {
        let scope = self.session()?.scope();
        Ok(format!(
            "{LOCAL}{}/{} ({})",
            self.account_id,
            self.role,
            &scope[..12]
        ))
    }

    fn save(&self, dir: &Path) -> Result<String, String> {
        let name = self.name()?;
        let metadata = serde_json::to_vec(self).map_err(|_| STORAGE)?;
        fsutil::ensure_private_dir(dir)
            .and_then(|()| fsutil::write_private(&local_file(dir, &name), &metadata))
            .map_err(|_| STORAGE)?;
        Ok(name)
    }

    fn read(path: &Path) -> Result<Self, String> {
        fsutil::check_write(path).map_err(|_| STORAGE)?;
        let bytes = std::fs::read(path).map_err(|_| UNAVAILABLE)?;
        let value: Self = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
        if local_file(path.parent().ok_or(INVALID)?, &value.name()?) != path {
            return Err(INVALID.into());
        }
        Ok(value)
    }
}

fn directory() -> Result<PathBuf, String> {
    Ok(super::data_root()
        .map_err(|_| STORAGE)?
        .join("aws-sso"))
}

fn local_file(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{:x}.json", Sha256::digest(name.as_bytes())))
}

pub(super) async fn profiles() -> Result<Vec<String>, String> {
    available_profiles(shared_profiles().await, directory())
}

pub(super) fn only_sso_profile(account_id: &str) -> Option<String> {
    let enrolled = available_profiles(Err(UNAVAILABLE.into()), directory()).ok()?;
    let prefix = format!("{LOCAL}{account_id}/");
    let mut matching = enrolled.into_iter().filter(|name| name.starts_with(&prefix));
    let only = matching.next()?;
    matching.next().is_none().then_some(only)
}

// An unreadable shared file or a damaged assignment must not hide unrelated
// profiles. Selecting a profile still validates the exact file from scratch.
fn available_profiles(
    shared: Result<ProfileSet, String>,
    dir: Result<PathBuf, String>,
) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    let mut error = None;
    match shared {
        Ok(profiles) => names.extend(
            profiles
                .profiles()
                .filter(|name| validate_profile(name).is_ok() && !name.starts_with(LOCAL))
                .map(str::to_owned),
        ),
        Err(err) => error = Some(err),
    }
    let load = || -> Result<Option<std::fs::ReadDir>, String> {
        let dir = dir?;
        fsutil::check_write(&dir).map_err(|_| STORAGE)?;
        match std::fs::read_dir(dir) {
            Ok(files) => Ok(Some(files)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(STORAGE.into()),
        }
    };
    match load() {
        Ok(Some(files)) => {
            for entry in files {
                let Ok(file) = entry else {
                    error = Some(STORAGE.into());
                    continue;
                };
                let path = file.path();
                if path.extension().is_some_and(|ext| ext == "json") {
                    match Assignment::read(&path).and_then(|a| a.name()) {
                        Ok(name) => names.push(name),
                        Err(err) => error = Some(err),
                    }
                }
            }
        }
        Err(err) => error = Some(err),
        Ok(None) => {}
    }
    if names.is_empty() {
        if let Some(err) = error {
            return Err(err);
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

pub(super) async fn save_sso_profile(
    start_url: &str,
    sso_region: &str,
    account_id: &str,
    role: &str,
) -> Result<String, String> {
    let assignment = Assignment {
        start_url: start_url.into(),
        region: sso_region.into(),
        account_id: account_id.into(),
        role: role.into(),
    };
    // Confirm this assignment is still accessible before saving it.
    assignment
        .session()?
        .credentials(account_id, role, crate::secrets::get)
        .await?;
    assignment.save(&directory()?)
}

enum Source {
    Keys(Credentials),
    Sso(Session, String, String),
}

// Follow only explicit source_profile links. Never run credential_process
// or substitute environment, container or instance credentials.
fn resolve<'a>(profiles: &'a ProfileSet, name: &str) -> Result<(Source, Vec<&'a Profile>), String> {
    let mut profile = profiles.get_profile(name).ok_or(UNAVAILABLE)?;
    let mut roles: Vec<&Profile> = Vec::new();
    loop {
        if [
            "credential_source",
            "credential_process",
            "web_identity_token_file",
            "mfa_serial",
            "login_session",
        ]
        .iter()
        .any(|key| profile.get(key).is_some())
        {
            return Err(UNSUPPORTED.into());
        }
        if roles.iter().any(|role| role.name() == profile.name()) {
            return Err(INVALID.into());
        }
        // Match SDK precedence for an intermediate source with static keys.
        let has_keys = profile.get("aws_access_key_id").is_some()
            && profile.get("aws_secret_access_key").is_some();
        if profile.get("role_arn").is_none() || (!roles.is_empty() && has_keys) {
            break;
        }
        if roles.len() >= 10 {
            return Err(INVALID.into());
        }
        roles.push(profile);
        let source = profile.get("source_profile").ok_or(UNSUPPORTED)?;
        if source == profile.name() {
            // A role may name itself when it contains its own base credentials.
            break;
        }
        profile = profiles.get_profile(source).ok_or(UNAVAILABLE)?;
    }
    let source = if [
        "sso_session",
        "sso_start_url",
        "sso_region",
        "sso_account_id",
        "sso_role_name",
    ]
    .iter()
    .any(|key| profile.get(key).is_some())
    {
        if profile.get("aws_access_key_id").is_some()
            || profile.get("aws_secret_access_key").is_some()
        {
            return Err(INVALID.into());
        }
        let (url, region, identifier) = match profile.get("sso_session") {
            Some(name) => {
                if name.is_empty()
                    || profile.get("sso_start_url").is_some()
                    || profile.get("sso_region").is_some()
                {
                    return Err(INVALID.into());
                }
                let session = profiles.sso_session(name).ok_or(INVALID)?;
                (
                    session.get("sso_start_url").ok_or(INVALID)?,
                    session.get("sso_region").ok_or(INVALID)?,
                    name,
                )
            }
            None => {
                let url = profile.get("sso_start_url").ok_or(INVALID)?;
                (url, profile.get("sso_region").ok_or(INVALID)?, url)
            }
        };
        let account = profile.get("sso_account_id").ok_or(INVALID)?;
        let role = profile.get("sso_role_name").ok_or(INVALID)?;
        sso::validate_assignment(account, role)?;
        Source::Sso(
            Session::new(url, region, Some(identifier))?,
            account.into(),
            role.into(),
        )
    } else {
        let key = profile
            .get("aws_access_key_id")
            .filter(|s| !s.is_empty())
            .ok_or(UNSUPPORTED)?;
        let secret = profile
            .get("aws_secret_access_key")
            .filter(|s| !s.is_empty())
            .ok_or(INVALID)?;
        let token = profile
            .get("aws_session_token")
            .or_else(|| profile.get("aws_security_token"));
        Source::Keys(Credentials::new(
            key,
            secret,
            token.map(str::to_owned),
            None,
            "SharedProfile",
        ))
    };
    Ok((source, roles))
}

fn local(name: &str) -> Result<Source, String> {
    let assignment = Assignment::read(&local_file(&directory()?, name))?;
    Ok(Source::Sso(
        assignment.session()?,
        assignment.account_id,
        assignment.role,
    ))
}

pub(super) async fn login(profile: &str) -> Result<(), String> {
    validate_profile(profile)?;
    let source = if profile.starts_with(LOCAL) {
        local(profile)?
    } else {
        resolve(&shared_profiles().await?, profile)?.0
    };
    match source {
        Source::Sso(session, ..) => session.login().await.map(|_| ()),
        Source::Keys(_) => Err("This AWS profile does not use IAM Identity Center.".into()),
    }
}

pub(super) async fn config(
    profile: &str,
    region: &str,
    read_secret: ReadSecret,
) -> Result<SdkConfig, String> {
    validate_profile(profile)?;
    validate_region(region)?;
    let shared;
    let (source, roles) = if profile.starts_with(LOCAL) {
        (local(profile)?, Vec::new())
    } else {
        shared = shared_profiles().await?;
        resolve(&shared, profile)?
    };
    let mut credentials = match source {
        Source::Keys(keys) => keys,
        Source::Sso(session, account, role) => {
            session.credentials(&account, &role, read_secret).await?
        }
    };
    for role in roles.into_iter().rev() {
        let response = aws_sdk_sts::Client::new(&authenticated(region, credentials))
            .assume_role()
            .role_arn(role.get("role_arn").ok_or(INVALID)?)
            .role_session_name(
                role.get("role_session_name")
                    .unwrap_or(crate::identity::current().main_binary),
            )
            .set_external_id(role.get("external_id").map(str::to_owned))
            .set_duration_seconds(
                role.get("duration_seconds")
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| INVALID)?,
            )
            .send()
            .await
            .map_err(|_| "Could not assume the AWS role. Check your sign-in and permissions.")?;
        let keys = response.credentials().ok_or(INVALID)?;
        credentials = Credentials::new(
            keys.access_key_id(),
            keys.secret_access_key(),
            Some(keys.session_token().into()),
            Some((*keys.expiration()).try_into().map_err(|_| INVALID)?),
            "AssumeRole",
        );
    }
    Ok(authenticated(region, credentials))
}
