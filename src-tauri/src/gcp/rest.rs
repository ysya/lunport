//! The blocking client behind the broker's Google calls: OS Login's login profile and key import over one `reqwest::blocking::Client`,
//! and the Privileged Access Manager calls (the grant search, requesting a grant, reading one back) through Google's client library
//! with Lunport's credentials plugged in (`gcp/credentials.rs`). The bearer token comes from a `TokenSource`, every failure is a
//! sentence, and a trait lets the directory tests script the answers.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use google_cloud_gax::paginator::ItemPaginator as _;
use google_cloud_privilegedaccessmanager_v1 as pam_api;

use super::auth::{user_agent, AuthError, TokenSource};
use super::credentials::credentials;
use super::oslogin::{parse_profile, LoginProfile};
use super::pam::{EntitlementInfo, Grant};
use super::profiles::GoogleIdentity;

const OSLOGIN_BASE: &str = "https://oslogin.googleapis.com";
const PAM_BASE: &str = "https://privilegedaccessmanager.googleapis.com";
const PAM_API: &str = "Privileged Access Manager";
pub(super) const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
/// A page of the grant search, which answers every grant the caller ever created on the entitlement (ended ones included) and may hold
/// fewer than asked: every page is read, up to `GRANTS_PAGES`, so the one active grant of someone who requests one every day is found.
const GRANTS_PAGE: i32 = 50;
const GRANTS_PAGES: usize = 10;
/// A page of the entitlement search, and the most entitlements one scope lists (the search answers only those the caller may request).
const ENTITLEMENTS_PAGE: i32 = 100;
const MAX_ENTITLEMENTS: usize = 500;

/// Why a call to Google did not answer. Every text is a sentence for the person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GcpError {
    Auth(AuthError),
    /// `401` or `403`: the account may not call this API (or the token lacks the scope). Cloud SQL's `403` that says its API is not
    /// enabled in the project is a `Refused` instead, since no account or grant makes the call work until the project enables the API.
    Denied { api: &'static str, status: u16, account: String },
    /// Any other unsuccessful status.
    Http { api: &'static str, status: u16 },
    /// The API refused what was asked, and said why in its own words: a `400` (a duration over the entitlement's maximum, a missing
    /// justification), and for Cloud SQL also a `404` (no such instance or project) and the `403` that says its API is not enabled in the
    /// project.
    /// The message may end in a period; the sentence made of it does not repeat it.
    Refused { api: &'static str, message: String },
    Network(String),
    /// The answer was not the JSON the API documents.
    Malformed(String),
}

impl fmt::Display for GcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GcpError::Auth(error) => write!(f, "{error}"),
            GcpError::Denied { api, status, account } => write!(f, "{account} may not call the {api} API (HTTP {status})."),
            GcpError::Http { api, status } => write!(f, "The {api} API answered {status}."),
            // A message that already ends in a period (the Cloud SQL sentences do) does not get a second one.
            GcpError::Refused { api, message } => write!(f, "{api} refused the request: {}.", message.trim_end_matches('.')),
            GcpError::Network(text) => write!(f, "Google's API could not be reached: {text}."),
            GcpError::Malformed(text) => write!(f, "Google's API answered with something unexpected: {text}."),
        }
    }
}

impl std::error::Error for GcpError {}

/// The Google calls the broker makes before connecting. `who` names the profile and its Google account (an email), or asks for the default one; the
/// calls block (the broker's threads are plain threads) and take a network round trip each.
pub trait GcpClient: Send + Sync {
    fn login_profile(&self, who: &GoogleIdentity, project: &str) -> Result<LoginProfile, GcpError>;
    /// Registers `key_line` (an OpenSSH public key line) with OS Login for `project` and returns the profile as it is afterwards. OS Login
    /// creates the POSIX account on the first import, as `gcloud compute ssh` relies on.
    fn import_ssh_public_key(&self, who: &GoogleIdentity, project: &str, key_line: &str) -> Result<LoginProfile, GcpError>;
    /// The caller's own grants on the entitlement `entitlement` (its full name, `pam::EntitlementName::full`), whatever their state.
    fn grants(&self, who: &GoogleIdentity, entitlement: &str) -> Result<Vec<Grant>, GcpError>;
    /// Requests a grant on the entitlement `entitlement` (its full name) for `duration_secs` with `justification`, and answers the grant
    /// as PAM created it (usually still `ACTIVATING`).
    fn create_grant(&self, who: &GoogleIdentity, entitlement: &str, duration_secs: u32, justification: &str) -> Result<Grant, GcpError>;
    /// The entitlements in `scope` (`<parent>/locations/<location>`) the caller may request a grant on.
    /// The fakes of the tests that never search answer none.
    fn search_entitlements(&self, _who: &GoogleIdentity, _scope: &str) -> Result<Vec<EntitlementInfo>, GcpError> {
        Ok(Vec::new())
    }
    /// The grant `name` (`projects/…/grants/…`) as it is now.
    fn get_grant(&self, who: &GoogleIdentity, name: &str) -> Result<Grant, GcpError>;
}

/// `GcpClient` over HTTPS: reqwest for OS Login, the client library for PAM.
pub struct RestClient {
    tokens: Arc<dyn TokenSource>,
    http: reqwest::blocking::Client,
    oslogin_base: String,
    pam_base: String,
    /// The client library is asynchronous; the calls here block on this runtime, as reqwest's blocking client blocks on its own.
    runtime: Option<tokio::runtime::Runtime>,
    /// One library client per identity (the credentials differ, between two profiles' sign-ins of one account too), built on first use.
    pam: Mutex<HashMap<GoogleIdentity, pam_api::client::PrivilegedAccessManager>>,
    /// How long one call may take, OS Login's and the library's alike.
    timeout: Duration,
}

impl Drop for RestClient {
    fn drop(&mut self) {
        // The last console may release its library on an asynchronous executor.
        if tokio::runtime::Handle::try_current().is_ok() {
            if let Some(runtime) = self.runtime.take() {
                runtime.shutdown_background();
            }
        }
    }
}

impl RestClient {
    fn runtime(&self) -> &tokio::runtime::Runtime {
        self.runtime.as_ref().expect("the client owns its runtime until drop")
    }

    pub fn new(tokens: Arc<dyn TokenSource>) -> RestClient {
        RestClient::with_bases(tokens, OSLOGIN_BASE, PAM_BASE)
    }

    /// The client against other base URLs (tests point both at a mock server).
    pub fn with_bases(tokens: Arc<dyn TokenSource>, oslogin_base: &str, pam_base: &str) -> RestClient {
        RestClient::with_bases_and_timeout(tokens, oslogin_base, pam_base, HTTP_TIMEOUT)
    }

    /// `with_bases` with the per-call timeout given (tests use a short one).
    pub fn with_bases_and_timeout(tokens: Arc<dyn TokenSource>, oslogin_base: &str, pam_base: &str, timeout: Duration) -> RestClient {
        let http = reqwest::blocking::Client::builder().timeout(timeout).user_agent(user_agent()).build().expect("the REST client builds from fixed options");
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime builds from fixed options");
        RestClient {
            tokens,
            http,
            oslogin_base: oslogin_base.trim_end_matches('/').to_string(),
            pam_base: pam_base.trim_end_matches('/').to_string(),
            runtime: Some(runtime),
            pam: Mutex::new(HashMap::new()),
            timeout,
        }
    }

    /// The token source this client signs its calls with, for a caller that checks a sign-in itself (the Google Cloud page's account
    /// list): one source means one token cache, so a check warms the calls that follow and a call warms the next check.
    pub fn tokens(&self) -> Arc<dyn TokenSource> {
        Arc::clone(&self.tokens)
    }

    /// The account the token source resolves `who` to (the active gcloud account when none is named), for the sentences; a
    /// credentials problem ends here, before the library is asked for anything.
    fn pam_account(&self, who: &GoogleIdentity) -> Result<String, GcpError> {
        self.tokens.access_token(who).map(|token| token.account).map_err(GcpError::Auth)
    }

    /// The library's PAM client for `who`, built once.
    fn pam_client(&self, who: &GoogleIdentity) -> Result<pam_api::client::PrivilegedAccessManager, GcpError> {
        if let Some(client) = self.pam.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).get(who) {
            return Ok(client.clone());
        }
        // One call, one timeout, as for OS Login: the library's own retries (ten attempts over a minute by default) are off, since the
        // broker's loops repeat what has to be repeated and look at `cancel` between tries; a call that hangs would otherwise hold a
        // session thread, and the grant gate with it, for as long as the socket lives.
        let built = self.runtime().block_on(async {
            pam_api::client::PrivilegedAccessManager::builder()
                .with_credentials(credentials(Arc::clone(&self.tokens), who.clone()))
                .with_endpoint(self.pam_base.clone())
                .with_attempt_timeout(self.timeout)
                .with_retry_policy(google_cloud_gax::retry_policy::NeverRetry)
                .build()
                .await
        });
        let client = built.map_err(|error| GcpError::Network(format!("the {PAM_API} client could not be set up: {error}")))?;
        self.pam.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(who.clone(), client.clone());
        Ok(client)
    }

    /// Sends `request` (built once the account is known, since OS Login's URLs carry it) with the bearer token and reads the JSON answer.
    fn call(
        &self,
        api: &'static str,
        who: &GoogleIdentity,
        request: impl FnOnce(&reqwest::blocking::Client, &str) -> reqwest::blocking::RequestBuilder,
    ) -> Result<serde_json::Value, GcpError> {
        let token = self.tokens.access_token(who).map_err(GcpError::Auth)?;
        let response = request(&self.http, &token.account).bearer_auth(token.value.as_str()).send().map_err(|error| GcpError::Network(describe(&error)))?;
        let status = response.status().as_u16();
        let body = response.text().map_err(|error| GcpError::Network(describe(&error)))?;
        match status {
            200..=299 => serde_json::from_str(&body).map_err(|_| GcpError::Malformed(format!("the {api} API did not answer with JSON"))),
            401 | 403 => Err(GcpError::Denied { api, status, account: token.account }),
            _ => Err(GcpError::Http { api, status }),
        }
    }
}

/// The account as a path segment (`frank%40example.com`).
fn segment(account: &str) -> String {
    url::form_urlencoded::byte_serialize(account.as_bytes()).collect()
}

pub(super) fn query(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in pairs {
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

/// A reqwest error without the URL it carries.
pub(super) fn describe(error: &reqwest::Error) -> String {
    let text = error.to_string();
    text.split(" for url").next().unwrap_or(&text).trim_end_matches('.').to_string()
}

impl GcpClient for RestClient {
    fn login_profile(&self, who: &GoogleIdentity, project: &str) -> Result<LoginProfile, GcpError> {
        let base = &self.oslogin_base;
        let answer = self.call("OS Login", who, |http, account| http.get(format!("{base}/v1/users/{}/loginProfile?{}", segment(account), query(&[("projectId", project)]))))?;
        parse_profile(&answer)
    }

    fn import_ssh_public_key(&self, who: &GoogleIdentity, project: &str, key_line: &str) -> Result<LoginProfile, GcpError> {
        let base = &self.oslogin_base;
        let body = serde_json::json!({ "key": key_line.trim() });
        let answer = self.call("OS Login", who, |http, account| {
            http.post(format!("{base}/v1/users/{}:importSshPublicKey?{}", segment(account), query(&[("projectId", project)]))).json(&body)
        })?;
        let profile = answer.get("loginProfile").ok_or_else(|| GcpError::Malformed("the key import answered without a login profile".to_string()))?;
        parse_profile(profile)
    }

    fn grants(&self, who: &GoogleIdentity, entitlement: &str) -> Result<Vec<Grant>, GcpError> {
        let account = self.pam_account(who)?;
        let client = self.pam_client(who)?;
        self.runtime().block_on(async {
            let mut items = client
                .search_grants()
                .set_parent(entitlement)
                .set_caller_relationship(pam_api::model::search_grants_request::CallerRelationshipType::HadCreated)
                .set_page_size(GRANTS_PAGE)
                .by_item();
            let mut grants = Vec::new();
            while let Some(item) = items.next().await {
                grants.push(Grant::from(item.map_err(|error| gax_error(&account, error))?));
                if grants.len() >= GRANTS_PAGE as usize * GRANTS_PAGES {
                    break;
                }
            }
            Ok(grants)
        })
    }

    fn create_grant(&self, who: &GoogleIdentity, entitlement: &str, duration_secs: u32, justification: &str) -> Result<Grant, GcpError> {
        let account = self.pam_account(who)?;
        let client = self.pam_client(who)?;
        let grant = pam_api::model::Grant::new()
            .set_requested_duration(google_cloud_wkt::Duration::clamp(i64::from(duration_secs), 0))
            .set_justification(pam_api::model::Justification::new().set_unstructured_justification(justification));
        self.runtime().block_on(client.create_grant().set_parent(entitlement).set_grant(grant).send()).map(Grant::from).map_err(|error| gax_error(&account, error))
    }

    fn search_entitlements(&self, who: &GoogleIdentity, scope: &str) -> Result<Vec<EntitlementInfo>, GcpError> {
        let account = self.pam_account(who)?;
        let client = self.pam_client(who)?;
        self.runtime().block_on(async {
            let mut items = client
                .search_entitlements()
                .set_parent(scope)
                .set_caller_access_type(pam_api::model::search_entitlements_request::CallerAccessType::GrantRequester)
                .set_page_size(ENTITLEMENTS_PAGE)
                .by_item();
            let mut found = Vec::new();
            while let Some(item) = items.next().await {
                found.push(EntitlementInfo::from(item.map_err(|error| gax_error(&account, error))?));
                if found.len() >= MAX_ENTITLEMENTS {
                    break;
                }
            }
            Ok(found)
        })
    }

    fn get_grant(&self, who: &GoogleIdentity, name: &str) -> Result<Grant, GcpError> {
        let account = self.pam_account(who)?;
        let client = self.pam_client(who)?;
        self.runtime().block_on(client.get_grant().set_name(name).send()).map(Grant::from).map_err(|error| gax_error(&account, error))
    }
}

/// What the library's error means in Lunport's sentences: a permission refusal names the account, a `400` carries PAM's own words,
/// any other status is just that, and a failure before any status is a network failure.
fn gax_error(account: &str, error: pam_api::Error) -> GcpError {
    match error.http_status_code() {
        Some(status @ (401 | 403)) => GcpError::Denied { api: PAM_API, status, account: account.to_string() },
        Some(400) => {
            let message = error.status().map(|status| status.message.trim().to_string()).filter(|message| !message.is_empty()).unwrap_or_else(|| error.to_string());
            GcpError::Refused { api: PAM_API, message: message.trim_end_matches('.').to_string() }
        }
        Some(status) => GcpError::Http { api: PAM_API, status },
        None => GcpError::Network(error.to_string().trim_end_matches('.').to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gcp::auth::{AuthError, StaticToken, Token, TokenSource};
    use serde_json::json;
    use std::sync::Arc;

    const ACCOUNT: &str = "frank@example.com";
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvBwpCj0GQWLW0hG8bQ4qJ8r7ZcXx9x2nH0f0e3Q1aB";

    fn frank() -> GoogleIdentity {
        GoogleIdentity::new(None, Some(ACCOUNT))
    }

    fn profile_json() -> serde_json::Value {
        json!({
            "name": "users/frank@example.com",
            "posixAccounts": [{ "primary": true, "username": "frank_example_com", "operatingSystemType": "LINUX" }],
            "sshPublicKeys": {}
        })
    }

    fn client(server: &mockito::Server) -> RestClient {
        RestClient::with_bases(Arc::new(StaticToken("t0k".into())), &server.url(), &server.url())
    }

    /// Every call to Google is bounded by the 20-second timeout, the library's calls included, and the library does
    /// not retry on its own (the broker's loops do that, watching `cancel`): a PAM server that does not answer in time is a network
    /// failure, reported as soon as the timeout passes.
    #[test]
    fn a_pam_call_that_does_not_answer_in_time_fails_at_once_as_a_network_error() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        // A server that answers every connection two seconds late, with an empty search result.
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut request = [0u8; 4096];
                    let _ = stream.read(&mut request);
                    std::thread::sleep(Duration::from_secs(2));
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
                });
            }
        });
        let client = RestClient::with_bases_and_timeout(Arc::new(StaticToken("t0k".into())), &base, &base, Duration::from_millis(300));
        let started = std::time::Instant::now();
        let result = client.grants(&frank(), "projects/acme-prod-123456/locations/global/entitlements/prod-operate");
        assert!(matches!(result, Err(GcpError::Network(_))), "{result:?}");
        assert!(started.elapsed() < Duration::from_millis(1500), "the library must not retry on its own: {:?}", started.elapsed());
    }

    #[test]
    fn a_login_profile_is_fetched_with_the_project_and_the_bearer_token() {
        let mut server = mockito::Server::new();
        let mock = server
            .mock("GET", "/v1/users/frank%40example.com/loginProfile")
            .match_query(mockito::Matcher::UrlEncoded("projectId".into(), "acme-dev-654321".into()))
            .match_header("authorization", "Bearer t0k")
            .with_header("content-type", "application/json")
            .with_body(profile_json().to_string())
            .create();
        let profile = client(&server).login_profile(&frank(), "acme-dev-654321").unwrap();
        assert_eq!(profile.username(), Some("frank_example_com"));
        mock.assert();
    }

    #[test]
    fn a_key_import_posts_the_line_and_returns_the_profile() {
        let mut server = mockito::Server::new();
        let mut returned = profile_json();
        returned["sshPublicKeys"] = json!({ "3b2f": { "key": KEY, "fingerprint": "3b2f" } });
        let mock = server
            .mock("POST", "/v1/users/frank%40example.com:importSshPublicKey")
            .match_query(mockito::Matcher::UrlEncoded("projectId".into(), "acme-dev-654321".into()))
            .match_header("authorization", "Bearer t0k")
            .match_body(mockito::Matcher::Json(json!({ "key": KEY })))
            .with_header("content-type", "application/json")
            .with_body(json!({ "loginProfile": returned, "details": "Key imported" }).to_string())
            .create();
        let profile = client(&server).import_ssh_public_key(&frank(), "acme-dev-654321", KEY).unwrap();
        assert!(profile.has_key(KEY));
        assert_eq!(profile.username(), Some("frank_example_com"));
        mock.assert();
    }

    #[test]
    fn a_403_is_denied_naming_the_account_and_api() {
        let mut server = mockito::Server::new();
        server.mock("GET", "/v1/users/frank%40example.com/loginProfile").match_query(mockito::Matcher::Any).with_status(403).create();
        let error = client(&server).login_profile(&frank(), "acme-dev-654321").unwrap_err();
        assert_eq!(error, GcpError::Denied { api: "OS Login", status: 403, account: ACCOUNT.into() });
        assert_eq!(error.to_string(), "frank@example.com may not call the OS Login API (HTTP 403).");
        server.mock("GET", "/v1/projects/p/locations/global/entitlements/e/grants:search").match_query(mockito::Matcher::Any).with_status(500).create();
        let error = client(&server).grants(&frank(), "projects/p/locations/global/entitlements/e").unwrap_err();
        assert_eq!(error, GcpError::Http { api: "Privileged Access Manager", status: 500 });
        assert_eq!(error.to_string(), "The Privileged Access Manager API answered 500.");
    }

    #[test]
    fn grants_are_searched_as_the_caller_created_them_and_filtered_here() {
        let mut server = mockito::Server::new();
        let mock = server
            .mock("GET", "/v1/projects/acme-prod-123456/locations/global/entitlements/prod-operate/grants:search")
            // The library sends enums by their number (`$alt=json;enum-encoding=int`): HAD_CREATED is 1.
            .match_query(mockito::Matcher::AllOf(vec![
                mockito::Matcher::UrlEncoded("callerRelationship".into(), "1".into()),
                mockito::Matcher::UrlEncoded("pageSize".into(), "50".into()),
            ]))
            .match_header("authorization", "Bearer t0k")
            .with_header("content-type", "application/json")
            .with_body(
                json!({ "grants": [
                    { "name": "…/grants/1", "state": "ENDED" },
                    { "name": "…/grants/2", "state": "ACTIVE", "requestedDuration": "1800s", "auditTrail": { "accessGrantTime": "2026-10-25T10:00:00Z" } },
                    { "name": "…/grants/3", "state": "SCHEDULED" }
                ]})
                .to_string(),
            )
            .create();
        let grants = client(&server).grants(&frank(), "projects/acme-prod-123456/locations/global/entitlements/prod-operate");
        mock.assert();
        let grants = grants.unwrap();
        assert_eq!(grants.len(), 3);
        assert_eq!(crate::gcp::pam::in_flight(&grants).len(), 2);
    }

    /// The search answers every grant the caller ever created on the entitlement, ended ones included, and a page may hold fewer than
    /// asked: the active grant of someone who requests one every day sits on a later page. Every page is read (mockito answers the
    /// most recently created matching mock, so the page-two mock comes second).
    #[test]
    fn grants_are_read_across_pages() {
        let mut server = mockito::Server::new();
        let path = "/v1/projects/acme-prod-123456/locations/global/entitlements/prod-operate/grants:search";
        let first = server
            .mock("GET", path)
            .match_query(mockito::Matcher::UrlEncoded("callerRelationship".into(), "1".into()))
            .with_header("content-type", "application/json")
            .with_body(json!({ "grants": [{ "name": "…/grants/1", "state": "ENDED" }, { "name": "…/grants/2", "state": "ENDED" }], "nextPageToken": "page-two" }).to_string())
            .expect(1)
            .create();
        let second = server
            .mock("GET", path)
            .match_query(mockito::Matcher::UrlEncoded("pageToken".into(), "page-two".into()))
            .with_header("content-type", "application/json")
            .with_body(json!({ "grants": [{ "name": "…/grants/3", "state": "ACTIVE" }] }).to_string())
            .expect(1)
            .create();
        let grants = client(&server).grants(&frank(), "projects/acme-prod-123456/locations/global/entitlements/prod-operate").unwrap();
        assert_eq!(grants.iter().map(|grant| grant.state.as_str()).collect::<Vec<_>>(), vec!["ENDED", "ENDED", "ACTIVE"]);
        first.assert();
        second.assert();
    }

    /// Requesting a grant: the entitlement as the parent, the duration and the justification
    /// as PAM writes them, and the grant PAM answers, still activating.
    #[test]
    fn create_grant_sends_the_parent_duration_and_justification_and_answers_the_grant() {
        let mut server = mockito::Server::new();
        // The library adds its own query parameters (`$alt=json;enum-encoding=int`, an empty `requestId`); only the path matters here.
        let mock = server
            .mock("POST", "/v1/projects/acme-prod-123456/locations/global/entitlements/prod-operate/grants")
            .match_query(mockito::Matcher::Any)
            .match_header("authorization", "Bearer t0k")
            .match_body(mockito::Matcher::PartialJson(json!({ "requestedDuration": "1800s", "justification": { "unstructuredJustification": "restart app-api" } })))
            .with_header("content-type", "application/json")
            .with_body(
                json!({
                    "name": "projects/acme-prod-123456/locations/global/entitlements/prod-operate/grants/42",
                    "state": "ACTIVATING",
                    "requestedDuration": "1800s",
                    "justification": { "unstructuredJustification": "restart app-api" }
                })
                .to_string(),
            )
            .expect(1)
            .create();
        let grant = client(&server).create_grant(&frank(), "projects/acme-prod-123456/locations/global/entitlements/prod-operate", 1800, "restart app-api").unwrap();
        assert_eq!(grant.name, "projects/acme-prod-123456/locations/global/entitlements/prod-operate/grants/42");
        assert_eq!((grant.state.as_str(), grant.requested_duration.as_deref(), grant.justification.as_deref()), ("ACTIVATING", Some("1800s"), Some("restart app-api")));
        assert_eq!(grant.until(), None, "no grant time yet");
        mock.assert();
    }

    /// Grants on a folder's entitlement go to the folder's path: the name is the parent, whatever it is.
    #[test]
    fn a_folder_entitlement_is_addressed_by_its_own_name() {
        let mut server = mockito::Server::new();
        let mock = server
            .mock("GET", "/v1/folders/123456789012/locations/global/entitlements/break-glass/grants:search")
            .match_query(mockito::Matcher::Any)
            .with_header("content-type", "application/json")
            .with_body(json!({ "grants": [] }).to_string())
            .expect(1)
            .create();
        assert_eq!(client(&server).grants(&frank(), "folders/123456789012/locations/global/entitlements/break-glass").unwrap(), vec![]);
        mock.assert();
    }

    /// The entitlements the caller may request in a scope: asked as a grant requester, every page,
    /// with what each gives, its longest grant and whether an approver must approve.
    #[test]
    fn entitlements_are_searched_as_a_grant_requester_across_pages() {
        let mut server = mockito::Server::new();
        let path = "/v1/projects/acme-dev-654321/locations/global/entitlements:search";
        let first = server
            .mock("GET", path)
            // GRANT_REQUESTER is 1 in the library's integer enum encoding.
            .match_query(mockito::Matcher::AllOf(vec![
                mockito::Matcher::UrlEncoded("callerAccessType".into(), "1".into()),
                mockito::Matcher::UrlEncoded("pageSize".into(), "100".into()),
            ]))
            .match_header("authorization", "Bearer t0k")
            .with_header("content-type", "application/json")
            .with_body(
                json!({
                    "entitlements": [{
                        "name": "projects/acme-dev-654321/locations/global/entitlements/dev-operate",
                        "maxRequestDuration": "3600s",
                        "privilegedAccess": { "gcpIamAccess": {
                            "resourceType": "cloudresourcemanager.googleapis.com/Project",
                            "resource": "//cloudresourcemanager.googleapis.com/projects/acme-dev-654321",
                            "roleBindings": [{ "role": "roles/container.developer" }, { "role": "roles/cloudsql.client" }]
                        }}
                    }],
                    "nextPageToken": "two"
                })
                .to_string(),
            )
            .expect(1)
            .create();
        let second = server
            .mock("GET", path)
            .match_query(mockito::Matcher::UrlEncoded("pageToken".into(), "two".into()))
            .with_header("content-type", "application/json")
            .with_body(
                json!({ "entitlements": [{
                    "name": "projects/acme-dev-654321/locations/global/entitlements/dev-admin",
                    "approvalWorkflow": { "manualApprovals": { "steps": [{ "approvalsNeeded": 1 }] } }
                }]})
                .to_string(),
            )
            .expect(1)
            .create();
        let found = client(&server).search_entitlements(&frank(), "projects/acme-dev-654321/locations/global").unwrap();
        first.assert();
        second.assert();
        assert_eq!(
            found,
            vec![
                EntitlementInfo {
                    name: "projects/acme-dev-654321/locations/global/entitlements/dev-operate".into(),
                    max_duration_secs: Some(3600),
                    needs_approval: false,
                    roles: vec![
                        ("roles/container.developer".into(), "projects/acme-dev-654321".into()),
                        ("roles/cloudsql.client".into(), "projects/acme-dev-654321".into())
                    ],
                },
                EntitlementInfo { name: "projects/acme-dev-654321/locations/global/entitlements/dev-admin".into(), max_duration_secs: None, needs_approval: true, roles: vec![] },
            ]
        );
    }

    #[test]
    fn a_400_from_pam_is_its_own_sentence() {
        let mut server = mockito::Server::new();
        let mock = server
            .mock("POST", "/v1/projects/acme-prod-123456/locations/global/entitlements/prod-operate/grants")
            .match_query(mockito::Matcher::Any)
            .with_status(400)
            .with_header("content-type", "application/json")
            .with_body(json!({ "error": { "code": 400, "message": "requested_duration exceeds the maximum", "status": "INVALID_ARGUMENT" } }).to_string())
            .expect(1)
            .create();
        let error = client(&server).create_grant(&frank(), "projects/acme-prod-123456/locations/global/entitlements/prod-operate", 7200, "x").unwrap_err();
        mock.assert();
        assert_eq!(error, GcpError::Refused { api: "Privileged Access Manager", message: "requested_duration exceeds the maximum".into() });
        assert_eq!(error.to_string(), "Privileged Access Manager refused the request: requested_duration exceeds the maximum.");
    }

    /// A refusal's message may already end in a period (the Cloud SQL sentences do): the sentence does not get a second one.
    #[test]
    fn a_refusal_that_ends_in_a_period_is_not_given_a_second_one() {
        let sentence = |message: &str| GcpError::Refused { api: "Cloud SQL Admin", message: message.into() }.to_string();
        assert_eq!(
            sentence("Cloud SQL has no instance acme-dev-654321:asia-east1:orders-pg."),
            "Cloud SQL Admin refused the request: Cloud SQL has no instance acme-dev-654321:asia-east1:orders-pg."
        );
        assert_eq!(sentence("requested_duration exceeds the maximum"), "Cloud SQL Admin refused the request: requested_duration exceeds the maximum.");
    }

    #[test]
    fn get_grant_reads_a_grant_by_name() {
        let mut server = mockito::Server::new();
        let name = "projects/acme-prod-123456/locations/global/entitlements/prod-operate/grants/42";
        server
            .mock("GET", format!("/v1/{name}").as_str())
            .match_query(mockito::Matcher::Any)
            .match_header("authorization", "Bearer t0k")
            .with_header("content-type", "application/json")
            .with_body(json!({ "name": name, "state": "ACTIVE", "requestedDuration": "1800s", "auditTrail": { "accessGrantTime": "2027-01-15T08:00:00Z" } }).to_string())
            .create();
        let grant = client(&server).get_grant(&frank(), name).unwrap();
        assert_eq!(grant.state, "ACTIVE");
        assert_eq!(grant.access_grant_time.as_deref(), Some("2027-01-15T08:00:00Z"));
        assert_eq!(grant.until(), Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000 + 1800)));
    }

    #[test]
    fn the_client_hands_out_the_token_source_it_signs_with() {
        let tokens: Arc<dyn TokenSource> = Arc::new(StaticToken("t0k".into()));
        let client = RestClient::with_bases(Arc::clone(&tokens), "http://127.0.0.1", "http://127.0.0.1");
        assert!(Arc::ptr_eq(&client.tokens(), &tokens), "the same source, so the same token cache");
        assert_eq!(client.tokens().access_token(&frank()).unwrap().account, ACCOUNT);
    }

    #[test]
    fn an_async_console_can_release_the_last_cloud_client() {
        let client = RestClient::with_bases(
            Arc::new(StaticToken("fixture".into())), "http://127.0.0.1", "http://127.0.0.1",
        );
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        runtime.block_on(async move { drop(client) });
    }

    #[test]
    fn a_credentials_problem_is_reported_as_such() {
        struct NoCredentials;
        impl TokenSource for NoCredentials {
            fn access_token(&self, who: &GoogleIdentity) -> Result<Token, AuthError> {
                let account = who.account.as_deref();
                Err(AuthError::NoCredentials { account: account.map(str::to_string), config_dir: "/d".into() })
            }
        }
        let server = mockito::Server::new();
        let client = RestClient::with_bases(Arc::new(NoCredentials), &server.url(), &server.url());
        let error = client.login_profile(&frank(), "acme-dev-654321").unwrap_err();
        assert_eq!(error, GcpError::Auth(AuthError::NoCredentials { account: Some(ACCOUNT.into()), config_dir: "/d".into() }));
        assert!(error.to_string().starts_with("No Google Cloud credentials for frank@example.com"));
    }
}
