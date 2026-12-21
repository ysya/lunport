//! IAM Identity Center device grant. Only the short-lived access token goes
//! to the OS credential store. Never edit the shared SDK/CLI token cache.
use super::{sdk, validate_region, ReadSecret, INVALID};
use crate::{fsutil, secrets};
use aws_credential_types::Credentials;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    time::{Duration, SystemTime},
};
use tokio::time::{sleep, timeout};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const SIGN_IN: &str = "AWS sign-in failed. Check the Identity Center start URL and SSO region.";
const EXPIRED: &str = "AWS sign-in expired. Sign in again.";
const STORE: &str = "Could not access the OS credential store for AWS sign-in.";
const BAD_URL: &str =
    "Enter an IAM Identity Center start URL such as https://acme.awsapps.com/start.";
const BAD_ROLE: &str = "Choose an AWS account and role.";

#[derive(Clone, Debug)]
pub struct Account {
    pub account_id: String,
    pub name: String,
}

fn validate_account(account: &str) -> Result<(), String> {
    if account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(BAD_ROLE.into())
    }
}

pub(super) fn validate_assignment(account: &str, role: &str) -> Result<(), String> {
    validate_account(account)?;
    if role.is_empty()
        || role.len() > 64
        || !role
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
    {
        return Err(BAD_ROLE.into());
    }
    Ok(())
}

fn https(raw: &str) -> Option<Url> {
    if raw.len() > 2048 || raw.trim() != raw || raw.chars().any(char::is_control) {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    (url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none())
    .then_some(url)
}

fn verification(raw: &str, region: &str) -> Result<Url, String> {
    let url = https(raw).ok_or(SIGN_IN)?;
    let domain = url.domain().ok_or(SIGN_IN)?;
    if !crate::aws::binding::suffixes(region)
        .iter()
        .any(|suffix| domain == format!("device.sso.{region}.{suffix}"))
    {
        return Err(SIGN_IN.into());
    }
    Ok(url)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Token {
    start_url: String,
    region: String,
    access_token: String,
    expires_at: String,
}

impl Drop for Token {
    fn drop(&mut self) {
        self.access_token.zeroize();
    }
}

pub(super) struct Session {
    start_url: String,
    region: String,
    // Shared profiles use either the sso-session name or the legacy start URL.
    // Newly enrolled profiles never fall back to another application's cache.
    shared_identifier: Option<String>,
}

impl Session {
    pub(super) fn new(
        start_url: &str,
        region: &str,
        identifier: Option<&str>,
    ) -> Result<Self, String> {
        validate_region(region)?;
        let start_url = start_url
            .strip_suffix("#/")
            .or_else(|| start_url.strip_suffix('#'))
            .unwrap_or(start_url);
        let url = https(start_url).ok_or(BAD_URL)?;
        let host = url.domain().ok_or(BAD_URL)?;
        let classic = host.ends_with(".awsapps.com") && matches!(url.path(), "/start" | "/start/");
        let regional = host.ends_with(&format!(".portal.{region}.app.aws")) && url.path() == "/";
        let gov = region.starts_with("us-gov-")
            && (host == "start.us-gov-home.awsapps.com"
                || host == format!("start.{region}.us-gov-home.awsapps.com"))
            && url
                .path()
                .trim_end_matches('/')
                .strip_prefix("/directory/")
                .is_some_and(|id| {
                    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
        // The saved value must be just the portal URL, without query strings,
        // credentials, browser routing fragments or normalized path segments.
        let canonical = format!("https://{host}{}", url.path());
        if !(classic || regional || gov)
            || (start_url != canonical && start_url != canonical.trim_end_matches('/'))
        {
            return Err(BAD_URL.into());
        }
        Ok(Self {
            start_url: start_url.into(),
            region: region.into(),
            shared_identifier: identifier.map(str::to_owned),
        })
    }

    pub(super) fn scope(&self) -> String {
        let mut digest = Sha256::new();
        digest.update(self.start_url.as_bytes());
        digest.update([0]);
        digest.update(self.region.as_bytes());
        if let Some(id) = &self.shared_identifier {
            digest.update([0]);
            digest.update(id.as_bytes());
        }
        format!("{:x}", digest.finalize())
    }

    fn key(&self) -> String {
        format!("aws-sso:{}", self.scope())
    }

    fn decode(&self, bytes: &[u8]) -> Result<Token, String> {
        let token: Token = serde_json::from_slice(bytes).map_err(|_| EXPIRED)?;
        let expiry = DateTime::parse_from_rfc3339(&token.expires_at).map_err(|_| EXPIRED)?;
        if token.region != self.region
            || token.start_url.trim_end_matches("#/").trim_end_matches('#') != self.start_url
            || token.access_token.is_empty()
            || expiry <= Utc::now()
        {
            return Err(EXPIRED.into());
        }
        Ok(token)
    }

    fn read_shared(&self, home: &Path) -> Result<Token, String> {
        let id = self.shared_identifier.as_deref().ok_or(EXPIRED)?;
        // Match the SDK's cache filename for this session only.
        let file = format!("{:x}.json", sha1::Sha1::digest(id.as_bytes()));
        let path = home.join(".aws/sso/cache").join(file);
        fsutil::check_write(&path).map_err(|_| EXPIRED)?;
        let bytes = Zeroizing::new(std::fs::read(path).map_err(|_| EXPIRED)?);
        self.decode(&bytes)
    }

    async fn token(&self, read_secret: ReadSecret) -> Result<Token, String> {
        let key = self.key();
        let cached = tokio::task::spawn_blocking(move || read_secret(&key))
            .await
            .map_err(|_| STORE)?
            .map_err(|_| STORE)?;
        match cached {
            Some(json) => self.decode(Zeroizing::new(json).as_bytes()),
            None => self.read_shared(&fsutil::home_dir().map_err(|_| EXPIRED)?),
        }
    }

    pub(super) async fn login(&self) -> Result<Token, String> {
        let oidc = aws_sdk_ssooidc::Client::new(&sdk(&self.region));
        let token = self
            .authorize(&oidc, |url| {
                open::that_detached(url.as_str())
                    .map_err(|_| "Could not open the browser for AWS sign-in.".to_owned())
            })
            .await?;
        let json = Zeroizing::new(serde_json::to_string(&token).map_err(|_| STORE)?);
        let key = self.key();
        tokio::task::spawn_blocking(move || secrets::set(&key, &json))
            .await
            .map_err(|_| STORE)?
            .map_err(|_| STORE)?;
        Ok(token)
    }

    async fn authorize(
        &self,
        oidc: &aws_sdk_ssooidc::Client,
        open_browser: impl FnOnce(&Url) -> Result<(), String>,
    ) -> Result<Token, String> {
        let client = oidc
            .register_client()
            .client_name(crate::identity::current().product_name)
            .client_type("public")
            .scopes("sso:account:access")
            .grant_types(DEVICE_GRANT)
            .send()
            .await
            .map_err(|_| SIGN_IN)?;
        let id = client.client_id().ok_or(SIGN_IN)?;
        let secret = client.client_secret().ok_or(SIGN_IN)?;
        let auth = oidc
            .start_device_authorization()
            .client_id(id)
            .client_secret(secret)
            .start_url(&self.start_url)
            .send()
            .await
            .map_err(|_| SIGN_IN)?;
        let code = auth.device_code().ok_or(SIGN_IN)?;
        let url = verification(
            auth.verification_uri_complete().ok_or(SIGN_IN)?,
            &self.region,
        )?;
        let expires = u64::try_from(auth.expires_in())
            .ok()
            .filter(|s| *s > 0)
            .ok_or(EXPIRED)?;
        let mut interval = if auth.interval() > 0 {
            auth.interval() as u64
        } else {
            5
        };
        open_browser(&url)?;
        let result = timeout(Duration::from_secs(expires), async {
            loop {
                sleep(Duration::from_secs(interval)).await;
                let error = match oidc
                    .create_token()
                    .client_id(id)
                    .client_secret(secret)
                    .device_code(code)
                    .grant_type(DEVICE_GRANT)
                    .send()
                    .await
                {
                    Ok(response) => return Ok(response),
                    Err(error) => error,
                };
                let error = error.as_service_error().ok_or(SIGN_IN)?;
                if error.is_slow_down_exception() {
                    interval += 5;
                } else if error.is_access_denied_exception() {
                    return Err("AWS sign-in was declined.");
                } else if error.is_expired_token_exception() {
                    return Err(EXPIRED);
                } else if !error.is_authorization_pending_exception() {
                    return Err(SIGN_IN);
                }
            }
        })
        .await
        .map_err(|_| EXPIRED)??;
        let expiry = Utc::now() + chrono::Duration::seconds(i64::from(result.expires_in()));
        if result.expires_in() <= 0 {
            return Err(EXPIRED.into());
        }
        let token = Token {
            start_url: self.start_url.clone(),
            region: self.region.clone(),
            access_token: result
                .access_token
                .filter(|v| !v.is_empty())
                .ok_or(SIGN_IN)?,
            expires_at: expiry.to_rfc3339(),
        };
        Ok(token)
    }

    pub(super) async fn credentials(
        &self,
        account: &str,
        role: &str,
        read_secret: ReadSecret,
    ) -> Result<Credentials, String> {
        validate_assignment(account, role)?;
        let token = self.token(read_secret).await?;
        let response = aws_sdk_sso::Client::new(&sdk(&self.region))
            .get_role_credentials()
            .account_id(account)
            .role_name(role)
            .access_token(&token.access_token)
            .send()
            .await
            .map_err(|e| {
                if e.as_service_error()
                    .is_some_and(|e| e.is_unauthorized_exception())
                {
                    EXPIRED
                } else {
                    "Could not access the AWS role. Check your sign-in and permissions."
                }
            })?;
        let keys = response.role_credentials().ok_or(INVALID)?;
        let expiry = SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_millis(
                keys.expiration().try_into().map_err(|_| INVALID)?,
            ))
            .filter(|t| *t > SystemTime::now())
            .ok_or(EXPIRED)?;
        Ok(Credentials::new(
            keys.access_key_id().ok_or(INVALID)?,
            keys.secret_access_key().ok_or(INVALID)?,
            Some(keys.session_token().ok_or(INVALID)?.into()),
            Some(expiry),
            "IdentityCenter",
        ))
    }
}

pub(in crate::aws) async fn sso_accounts(
    start_url: &str,
    sso_region: &str,
) -> Result<Vec<Account>, String> {
    let session = Session::new(start_url, sso_region, None)?;
    let token = session.login().await?;
    let mut pages = aws_sdk_sso::Client::new(&sdk(sso_region))
        .list_accounts()
        .access_token(&token.access_token)
        .into_paginator()
        .send();
    let mut accounts = Vec::new();
    while let Some(page) = pages.next().await {
        let page =
            page.map_err(|_| "Could not list AWS accounts. Check your sign-in and permissions.")?;
        for item in page.account_list() {
            let account_id = item.account_id().ok_or(INVALID)?;
            validate_account(account_id)?;
            let name = item.account_name().unwrap_or_default();
            if name.chars().any(char::is_control) {
                return Err(INVALID.into());
            }
            accounts.push(Account {
                account_id: account_id.into(),
                name: name.into(),
            });
        }
    }
    accounts.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.account_id.cmp(&b.account_id))
    });
    Ok(accounts)
}

pub(in crate::aws) async fn sso_roles(
    start_url: &str,
    sso_region: &str,
    account_id: &str,
) -> Result<Vec<String>, String> {
    validate_account(account_id)?;
    let session = Session::new(start_url, sso_region, None)?;
    let token = session.token(secrets::get).await?;
    let mut pages = aws_sdk_sso::Client::new(&sdk(sso_region))
        .list_account_roles()
        .account_id(account_id)
        .access_token(&token.access_token)
        .into_paginator()
        .send();
    let mut roles = Vec::new();
    while let Some(page) = pages.next().await {
        let page =
            page.map_err(|_| "Could not list AWS roles. Check your sign-in and permissions.")?;
        for item in page.role_list() {
            let role = item.role_name().ok_or(INVALID)?;
            if item.account_id().is_some_and(|id| id != account_id) {
                return Err(INVALID.into());
            }
            validate_assignment(account_id, role)?;
            roles.push(role.to_owned());
        }
    }
    roles.sort();
    roles.dedup();
    Ok(roles)
}

#[cfg(test)]
mod tests {
    use super::*;
    const REGION: &str = "us-east-1";
    const PORTAL: &str = "https://acme.awsapps.com/start";

    #[test]
    fn only_an_aws_portal_and_its_regional_device_page_are_accepted() {
        for invalid in [
            "http://acme.awsapps.com/start",
            "https://acme.awsapps.com.example.com/start",
            "https://acme.awsapps.com/start?secret=hidden",
            "https://frank@acme.awsapps.com/start",
        ] {
            assert!(Session::new(invalid, REGION, None).is_err());
        }
        assert!(Session::new("https://acme.portal.us-east-1.app.aws", REGION, None).is_ok());
        assert!(Session::new(
            "https://start.us-gov-home.awsapps.com/directory/acme",
            "us-gov-west-1",
            None
        )
        .is_ok());
        assert!(verification("https://device.sso.us-east-1.amazonaws.com/", REGION).is_ok());
        assert!(verification("https://device.sso.us-east-1.api.aws/", REGION).is_ok());
        for invalid in [
            "https://device.sso.us-east-1.amazonaws.com.example.com/",
            "https://device.sso.us-west-2.amazonaws.com/",
            "file:///invalid",
        ] {
            assert!(verification(invalid, REGION).is_err());
        }
    }

    #[test]
    fn device_grant_opens_only_the_verification_page_and_polls_until_approved() {
        use mockito::Matcher::PartialJson;
        use serde_json::json;
        let mut server = mockito::Server::new();
        let register = server.mock("POST", "/client/register")
            .match_body(PartialJson(json!({"clientType":"public", "scopes":["sso:account:access"], "grantTypes":[DEVICE_GRANT]})))
            .with_body(json!({"clientId":"acme", "clientSecret":"synthetic"}).to_string()).create();
        let verification = "https://device.sso.us-east-1.amazonaws.com/?user_code=synthetic";
        let device = server.mock("POST", "/device_authorization")
            .match_body(PartialJson(json!({"clientId":"acme","startUrl":PORTAL})))
            .with_body(json!({"deviceCode":"fixture", "verificationUriComplete":verification, "expiresIn":60,"interval":1}).to_string()).create();
        let pending = server
            .mock("POST", "/token")
            .with_status(400)
            .with_header("x-amzn-errortype", "AuthorizationPendingException")
            .with_body(r#"{"error":"authorization_pending"}"#)
            .expect(1)
            .create();
        let approved = server
            .mock("POST", "/token")
            .match_body(PartialJson(
                json!({"deviceCode":"fixture","grantType":DEVICE_GRANT}),
            ))
            .with_body(json!({"accessToken":"synthetic","expiresIn":3600}).to_string())
            .expect(1)
            .create();
        let config = sdk(REGION)
            .into_builder()
            .endpoint_url(server.url())
            .build();
        let session = Session::new(PORTAL, REGION, None).unwrap();
        let mut opened = false;
        let token = crate::aws::run(Duration::from_secs(15), async {
            session
                .authorize(&aws_sdk_ssooidc::Client::new(&config), |url| {
                    assert_eq!(url.as_str(), verification);
                    opened = true;
                    Ok(())
                })
                .await
        })
        .unwrap();
        assert!(opened);
        assert_eq!(token.access_token, "synthetic");
        for request in [register, device, pending, approved] {
            request.assert();
        }
    }

    #[test]
    fn shared_cache_must_match_session_portal_region_and_expiry() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join(".aws/sso/cache");
        std::fs::create_dir_all(&cache).unwrap();
        let file = cache.join(format!("{:x}.json", sha1::Sha1::digest(b"acme")));
        let session = Session::new(PORTAL, REGION, Some("acme")).unwrap();
        let mut fixture = serde_json::json!({
            "accessToken": "synthetic",
            "startUrl": PORTAL,
            "region": REGION,
            "expiresAt": "2099-01-01T00:00:00Z",
        });
        std::fs::write(&file, fixture.to_string()).unwrap();
        assert!(session.read_shared(root.path()).is_ok());
        for other in [
            Session::new(PORTAL, REGION, None).unwrap(),
            Session::new(PORTAL, REGION, Some("other")).unwrap(),
            Session::new(PORTAL, "us-east-2", Some("acme")).unwrap(),
            Session::new("https://other.awsapps.com/start", REGION, Some("acme")).unwrap(),
        ] {
            assert!(other.read_shared(root.path()).is_err());
        }
        fixture["expiresAt"] = "2000-01-01T00:00:00Z".into();
        std::fs::write(&file, fixture.to_string()).unwrap();
        assert_eq!(session.read_shared(root.path()).err().unwrap(), EXPIRED);
        assert_eq!(session.decode(b"synthetic").err().unwrap(), EXPIRED);
    }
}
