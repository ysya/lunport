//! AWS service calls share one explicit local identity per operation. Neither
//! discovery nor the Session Manager transport starts an external program.
mod binding;
mod credentials;
mod inventory;
mod rds;
mod socket;
#[cfg(test)]
pub(crate) mod tests;
mod tunnel;
mod verified;

pub use binding::{
    bind, bind_rds, bound_profile, bound_rds_profile, hostname, refuse_rds_proxy, validate_account,
    validate_rds_endpoint, validate_target,
};
pub use credentials::{Account, ProfileKind, ProfileSummary};
pub use inventory::Instance;
pub use rds::{rds, RdsInstance};
pub(crate) use rds::{rds_ca, rds_password};
pub use tunnel::probe;
pub(crate) use tunnel::{open, open_remote, Guard};

use aws_config::SdkConfig;
use futures_util::FutureExt;
use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::sync::oneshot;
use tokio::time::timeout;

type ReadSecret = fn(&str) -> Result<Option<String>, crate::error::AppError>;

const REQUEST_LIMIT: Duration = Duration::from_secs(30);
const LOGIN_LIMIT: Duration = Duration::from_secs(600);
const INVALID_DATA: &str = "AWS returned an invalid response.";
const MISMATCH: &str =
    "This AWS profile belongs to a different account. Choose a profile for the saved AWS account.";

/// Where this computer keeps its AWS profile choices and SSO enrollments.
fn data_root() -> Result<std::path::PathBuf, crate::error::AppError> {
    #[cfg(test)]
    if let Some(root) = tests::data_root() {
        return Ok(root);
    }
    crate::fsutil::app_data_root()
}

#[derive(Clone, Debug)]
pub struct Identity {
    pub account_id: String,
    pub arn: String,
}

pub(crate) fn validate_profile(profile: &str) -> Result<(), String> {
    if profile.is_empty()
        || profile.len() > 256
        || profile.trim() != profile
        || profile.starts_with('-')
        || profile.chars().any(char::is_control)
        || profile.contains("://")
    {
        return Err("Choose a valid AWS profile.".into());
    }
    Ok(())
}

// A dropped probe, SSH handshake or session must not tear down the runtime
// responsible for collecting a late StartSession response and terminating it.
fn worker() -> Result<&'static Runtime, String> {
    static AWS: OnceLock<Result<Runtime, String>> = OnceLock::new();
    AWS.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name(crate::identity::thread_name("aws"))
            .enable_all()
            .build()
            .map_err(|_| "Could not start the AWS worker.".to_owned())
    })
    .as_ref()
    .map_err(Clone::clone)
}

// The desktop calls these on workers. The SSH engine uses the async path directly.
pub(crate) fn run<T>(
    limit: Duration,
    work: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    worker()?.block_on(async {
        timeout(limit, work)
            .await
            .map_err(|_| "The AWS request timed out.")?
    })
}

pub fn profiles() -> Result<Vec<String>, String> {
    run(REQUEST_LIMIT, credentials::profiles())
}

/// The same profiles with what this computer's files say of each: how it signs in and, when they name them, its account and
/// role. Nothing is asked of AWS, so an account that only its keys decide is not known here.
pub fn profile_summaries() -> Result<Vec<ProfileSummary>, String> {
    run(REQUEST_LIMIT, credentials::profile_summaries())
}

/// The one SSO profile this computer enrolled for the account; none when there are several to choose from.
pub(crate) fn only_sso_profile(account_id: &str) -> Option<String> {
    credentials::only_sso_profile(account_id)
}

// Dropping the UI sender ends the browser grant poll, including when the
// calling page goes away. The desktop worker itself may outlive that page.
fn sign_in<T>(
    cancel: oneshot::Receiver<()>,
    work: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    run(LOGIN_LIMIT, async {
        tokio::select! {
            biased;
            _ = cancel => Err("AWS sign-in cancelled.".to_owned()),
            result = work => result,
        }
    })
}

pub fn login(profile: &str, cancel: oneshot::Receiver<()>) -> Result<(), String> {
    validate_profile(profile)?;
    let result = sign_in(cancel, credentials::login(profile));
    forget_identities();
    result
}

pub fn sso_accounts(
    start_url: &str,
    sso_region: &str,
    cancel: oneshot::Receiver<()>,
) -> Result<Vec<Account>, String> {
    sign_in(cancel, credentials::sso_accounts(start_url, sso_region))
}

pub fn sso_roles(
    start_url: &str,
    sso_region: &str,
    account_id: &str,
) -> Result<Vec<String>, String> {
    run(
        REQUEST_LIMIT,
        credentials::sso_roles(start_url, sso_region, account_id),
    )
}

/// `account_name` is what IAM Identity Center called the account. It is kept with the profile on this computer, to label it.
pub fn save_sso_profile(
    start_url: &str,
    sso_region: &str,
    account_id: &str,
    account_name: &str,
    role: &str,
) -> Result<String, String> {
    let result = run(
        REQUEST_LIMIT,
        credentials::save_sso_profile(start_url, sso_region, account_id, account_name, role),
    );
    forget_identities();
    result
}

/// Always asks AWS. Connections after it use the profile as it was found here.
pub fn identity(profile: &str, region: &str) -> Result<Identity, String> {
    forget_identities();
    run(REQUEST_LIMIT, async {
        let config = config(profile, region, crate::secrets::get).await?;
        caller(&config).await
    })
}

pub fn instances(profile: &str, region: &str) -> Result<(Identity, Vec<Instance>), String> {
    run(REQUEST_LIMIT * 2, async {
        let config = config(profile, region, crate::secrets::get).await?;
        let owner = caller(&config).await?;
        let rows = inventory::instances(&config, region, &owner.account_id).await?;
        Ok((owner, rows))
    })
}

async fn config(profile: &str, region: &str, read_secret: ReadSecret) -> Result<SdkConfig, String> {
    validate_profile(profile)?;
    binding::validate_region(region)?;
    #[cfg(test)]
    if let Some(config) = tests::fixture_config(profile, region) {
        return Ok(config);
    }
    credentials::config(profile, region, read_secret).await
}

async fn caller(config: &SdkConfig) -> Result<Identity, String> {
    let response = aws_sdk_sts::Client::new(config)
        .get_caller_identity()
        .send()
        .await
        .map_err(|_| "Could not verify the AWS identity. Check the profile, sign-in and region.")?;
    let account_id = response.account.ok_or(INVALID_DATA)?;
    let arn = response.arn.ok_or(INVALID_DATA)?;
    if account_id.len() != 12
        || !account_id.bytes().all(|b| b.is_ascii_digit())
        || !arn.starts_with("arn:")
        || arn.chars().any(char::is_control)
        || arn.split(':').nth(4) != Some(account_id.as_str())
    {
        return Err(INVALID_DATA.into());
    }
    Ok(Identity { account_id, arn })
}

fn verified() -> Arc<verified::Cache> {
    #[cfg(test)]
    return tests::verified();
    #[cfg(not(test))]
    {
        static CACHE: OnceLock<Arc<verified::Cache>> = OnceLock::new();
        CACHE.get_or_init(Default::default).clone()
    }
}

/// After a refused connection or a changed profile, the next connection reads
/// the profile and asks AWS again.
pub(crate) fn forget_identities() {
    verified().clear();
}

// For connections. The account is checked with the same keys that are used.
async fn verified_config(
    profile: &str,
    region: &str,
    account_id: &str,
) -> Result<(SdkConfig, Identity), String> {
    let key = verified::Key {
        profile: profile.to_owned(),
        region: region.to_owned(),
        account_id: account_id.to_owned(),
    };
    // Boxed so that the SDK's deep futures do not nest inside every connection.
    let check = verify(profile, region, account_id, crate::secrets::get).boxed();
    verified().get(key, check).await
}

async fn verify(
    profile: &str,
    region: &str,
    account_id: &str,
    read_secret: ReadSecret,
) -> Result<(SdkConfig, Identity), String> {
    let config = config(profile, region, read_secret).await?;
    let owner = caller(&config).await?;
    if owner.account_id != account_id {
        return Err(MISMATCH.into());
    }
    Ok((config, owner))
}
