//! Only the AWS target travels with a host. Two computers can use different
//! local profiles for it, even when their AWS configuration is unrelated.
use crate::fsutil;
use std::path::{Path, PathBuf};

pub(super) fn validate_region(region: &str) -> Result<(), String> {
    let mut parts = region.split('-');
    let letters = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase());
    if region.len() <= 40
        && parts
            .next()
            .is_some_and(|s| (s.len() == 2 && letters(s)) || s == "eusc")
        && parts
            .next_back()
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        && parts.next().is_some_and(letters)
        && parts.all(letters)
    {
        Ok(())
    } else {
        Err("Enter an AWS region such as ap-northeast-1.".into())
    }
}

// Standard and dual-stack domains in the supported AWS partitions.
pub(super) fn suffixes(region: &str) -> [&'static str; 2] {
    if region.starts_with("cn-") {
        ["amazonaws.com.cn", "api.amazonwebservices.com.cn"]
    } else if region.starts_with("eusc-") {
        ["amazonaws.eu", "api.amazonwebservices.eu"]
    } else {
        ["amazonaws.com", "api.aws"]
    }
}

pub fn validate_account(account_id: &str) -> Result<(), String> {
    if account_id.len() != 12 || !account_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Enter a 12-digit AWS account ID.".into());
    }
    Ok(())
}

const PROXY: &str =
    "RDS Proxy endpoints are not supported. Enter the endpoint of the instance or cluster.";

// The first label is a name the owner chose, and may itself start with proxy-.
fn is_rds_proxy(host: &str) -> bool {
    host.split('.')
        .skip(1)
        .any(|label| label.starts_with("proxy-"))
}

/// A proxy presents a certificate that the regional RDS bundle does not cover.
/// Refuse it before connecting, but keep such a record readable in the library.
pub fn refuse_rds_proxy(host: &str) -> Result<(), String> {
    if is_rds_proxy(host) {
        return Err(PROXY.into());
    }
    Ok(())
}

pub fn validate_rds_endpoint(region: &str, host: &str) -> Result<(), String> {
    validate_region(region)?;
    let suffix = suffixes(region)[0];
    let matches_region = host.ends_with(&format!(".{region}.rds.{suffix}"))
        || (region.starts_with("cn-") && host.ends_with(&format!(".rds.{region}.{suffix}")));
    if !matches_region
        || host.len() > 253
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
        || host.split('.').count() != suffix.split('.').count() + 4
    {
        refuse_rds_proxy(host)?;
        return Err(
            "Enter an RDS endpoint in the selected AWS region without a port or URL scheme.".into(),
        );
    }
    Ok(())
}

pub fn validate_target(account_id: &str, region: &str, instance: &str) -> Result<(), String> {
    validate_account(account_id)?;
    validate_region(region)?;
    if !instance.strip_prefix("i-").is_some_and(|id| {
        matches!(id.len(), 8 | 17)
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        return Err("Enter an EC2 instance ID starting with i-.".into());
    }
    Ok(())
}

/// Changing account, region or instance must also change the SSH credential
/// and fingerprint endpoint. An absent route must never dial a real address.
pub fn hostname(account_id: &str, region: &str, instance: &str) -> String {
    format!("{instance}.{region}.{account_id}.ssm.invalid")
}

fn path(root: &Path, account: &str, region: &str, instance: &str) -> Result<PathBuf, String> {
    validate_target(account, region, instance)?;
    Ok(root
        .join("aws-profiles")
        .join(hostname(account, region, instance)))
}

fn store(file: &Path, profile: &str) -> Result<(), String> {
    super::validate_profile(profile)?;
    fsutil::ensure_private_dir(file.parent().expect("profile directory"))
        .and_then(|()| fsutil::write_private(file, profile.as_bytes()))
        .map_err(|_| "Could not save the AWS profile choice on this computer.".into())
}

fn read(file: &Path) -> Result<String, String> {
    let profile = std::fs::read_to_string(file).map_err(|_| {
        "Edit this host and choose an AWS profile on this computer before connecting.".to_string()
    })?;
    super::validate_profile(&profile)?;
    Ok(profile)
}

pub fn bind(account_id: &str, region: &str, instance: &str, profile: &str) -> Result<(), String> {
    let root = fsutil::app_data_root().map_err(|e| e.to_string())?;
    store(&path(&root, account_id, region, instance)?, profile)
}

pub fn bound_profile(account_id: &str, region: &str, instance: &str) -> Result<String, String> {
    let root = fsutil::app_data_root().map_err(|e| e.to_string())?;
    read(&path(&root, account_id, region, instance)?)
}

// Profile names stay on this device. Hash the validated target so the filename
// also fits on filesystems with a short per-component length limit.
fn rds_path(
    root: &Path,
    account: &str,
    region: &str,
    host: &str,
    port: u16,
) -> Result<PathBuf, String> {
    use sha2::{Digest, Sha256};
    validate_account(account)?;
    validate_rds_endpoint(region, host)?;
    if port == 0 {
        return Err("Enter a valid database port.".into());
    }
    let key = Sha256::digest(format!("{account}/{region}/{host}/{port}"));
    Ok(root.join("aws-rds-profiles").join(format!("{key:x}")))
}

pub fn bind_rds(
    account: &str,
    region: &str,
    host: &str,
    port: u16,
    profile: &str,
) -> Result<(), String> {
    let root = fsutil::app_data_root().map_err(|e| e.to_string())?;
    store(&rds_path(&root, account, region, host, port)?, profile)
}

pub fn bound_rds_profile(
    account: &str,
    region: &str,
    host: &str,
    port: u16,
) -> Result<String, String> {
    let root = fsutil::app_data_root().map_err(|e| e.to_string())?;
    read(&rds_path(&root, account, region, host, port)?).map_err(|_| {
        "Edit this database and choose an AWS profile on this computer before connecting.".into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const ACCOUNT: &str = "123456789012";
    const REGION: &str = "ap-northeast-1";
    const INSTANCE: &str = "i-0123456789abcdef0";

    #[test]
    fn rds_profiles_cannot_cross_endpoints_accounts_or_ports() {
        let root = tempfile::tempdir().unwrap();
        let host = "web-1.cluster-abcdefghijkl.ap-northeast-1.rds.amazonaws.com";
        let file = |account, name: &str, port| rds_path(root.path(), account, REGION, name, port);
        store(&file(ACCOUNT, host, 5432).unwrap(), "operations").unwrap();
        assert_eq!(
            read(&file(ACCOUNT, host, 5432).unwrap()).unwrap(),
            "operations"
        );
        assert!(read(&file("111122223333", host, 5432).unwrap()).is_err());
        assert!(read(&file(ACCOUNT, host, 5433).unwrap()).is_err());
        assert!(
            read(&file(ACCOUNT, &host.replace("cluster-", "cluster-ro-"), 5432).unwrap()).is_err()
        );
        for bad in [
            format!("{host}.example.com"),
            format!("../{host}"),
            host.replace(REGION, "us-east-1"),
            format!("{host}:5432"),
        ] {
            assert!(file(ACCOUNT, &bad, 5432).is_err());
        }
    }

    #[test]
    fn only_proxy_endpoints_are_refused_as_a_proxy() {
        for host in [
            "orders.proxy-abcdefghijkl.ap-northeast-1.rds.amazonaws.com",
            "read.endpoint.proxy-abcdefghijkl.ap-northeast-1.rds.amazonaws.com",
        ] {
            assert_eq!(refuse_rds_proxy(host).unwrap_err(), PROXY);
        }
        for host in [
            "proxy-1.abcdefghijkl.ap-northeast-1.rds.amazonaws.com",
            "web-1.cluster-ro-abcdefghijkl.ap-northeast-1.rds.amazonaws.com",
        ] {
            refuse_rds_proxy(host).unwrap();
            validate_rds_endpoint(REGION, host).unwrap();
        }
    }

    #[test]
    fn only_valid_ec2_targets_can_name_bindings() {
        for region in ["us-gov-west-1", REGION, "eu-central-1", "eusc-de-east-1"] {
            validate_target(ACCOUNT, region, "i-0123abcd").unwrap();
        }
        for region in [
            "",
            "us-1",
            "us--1",
            "us-east-1/..",
            "US-east-1",
            "us-east-1a",
        ] {
            assert!(validate_target(ACCOUNT, region, INSTANCE).is_err());
        }
        for id in [
            "i-0123456",
            "i-0123456g",
            "mi-0123456789abcdef0",
            "i-../file0",
        ] {
            assert!(validate_target(ACCOUNT, REGION, id).is_err());
        }
        assert!(validate_target("12345678901x", REGION, INSTANCE).is_err());
    }

    #[test]
    fn a_binding_is_device_and_target_specific_with_no_default_fallback() {
        let root = tempfile::tempdir().unwrap();
        let file = path(root.path(), ACCOUNT, REGION, INSTANCE).unwrap();
        assert!(read(&file).is_err());
        store(&file, "development").unwrap();
        assert_eq!(read(&file).unwrap(), "development");
        store(&file, "operations").unwrap();
        assert_eq!(read(&file).unwrap(), "operations");
        for other in [
            path(root.path(), "111122223333", REGION, INSTANCE),
            path(root.path(), ACCOUNT, "us-east-1", INSTANCE),
            path(root.path(), ACCOUNT, REGION, "i-12345678"),
            path(
                &root.path().join("another-device"),
                ACCOUNT,
                REGION,
                INSTANCE,
            ),
        ] {
            assert!(read(&other.unwrap()).is_err());
        }
        assert!(store(&file, "").is_err());
        assert_eq!(read(&file).unwrap(), "operations");
    }
}
