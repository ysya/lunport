//! Loopback-only service fixtures. Keep endpoints scoped to the calling test
//! thread so concurrent AWS tests never share configuration or touch user files.
use super::*;
mod rds_inventory;
use aws_credential_types::{provider::SharedCredentialsProvider, Credentials};
use mockito::{Matcher, Mock, Server};
use serde_json::json;
use std::{cell::RefCell, net::SocketAddr};

const ACCOUNT: &str = "123456789012";
const REGION: &str = "ap-northeast-1";
const INSTANCE: &str = "i-0123456789abcdef0";
pub(crate) const PROFILE: &str = "fixture-operations";
const STREAM: &str = "wss://ssmmessages.ap-northeast-1.amazonaws.com/v1/data-channel/test-session?role=publish_subscribe";

thread_local! {
    static FIXTURE: RefCell<Option<(String, SocketAddr)>> = const { RefCell::new(None) };
    static VERIFIED: RefCell<Arc<verified::Cache>> = RefCell::default();
    static ROOT: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

pub(crate) use super::credentials::tests::enroll;

pub(super) fn data_root() -> Option<std::path::PathBuf> {
    ROOT.with_borrow(|root| root.as_ref().map(|root| root.path().to_owned()))
}

/// Keeps the calling thread's profile choices and SSO enrollments in a folder of its own.
pub(crate) struct DataRoot;

impl DataRoot {
    pub(crate) fn new() -> Self {
        ROOT.set(Some(tempfile::tempdir().unwrap()));
        Self
    }
}

impl Drop for DataRoot {
    fn drop(&mut self) {
        ROOT.set(None);
    }
}

pub(super) fn verified() -> Arc<verified::Cache> {
    VERIFIED.with_borrow(Arc::clone)
}

pub(super) fn fixture_config(profile: &str, region: &str) -> Option<SdkConfig> {
    if profile != PROFILE {
        return None;
    }
    let url =
        FIXTURE.with_borrow(|fixture| fixture.as_ref().expect("missing AWS fixture").0.clone());
    let credentials = Credentials::new(
        "synthetic",
        "synthetic",
        Some("temporary".into()),
        None,
        "fixture",
    );
    Some(
        SdkConfig::builder()
            .behavior_version(aws_config::BehaviorVersion::latest())
            .credentials_provider(SharedCredentialsProvider::new(credentials))
            .region(aws_types::region::Region::new(region.to_owned()))
            .endpoint_url(url)
            .retry_config(aws_config::retry::RetryConfig::disabled())
            .build(),
    )
}

pub(super) fn fixture_peer() -> Option<SocketAddr> {
    FIXTURE.with_borrow(|fixture| fixture.as_ref().map(|(_, peer)| *peer))
}

pub(crate) struct Fixture {
    server: mockito::ServerGuard,
    identity: Mock,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        FIXTURE.set(None);
        VERIFIED.take();
    }
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Self::checking(None)
    }

    // The number of identity checks the test allows; at least one by default.
    fn checking(times: Option<usize>) -> Self {
        let mut server = Server::new();
        let identity = server.mock("POST", "/")
            .match_body(Matcher::Regex("Action=GetCallerIdentity".into()))
            .match_header("authorization", Matcher::Regex("/ap-northeast-1/sts/aws4_request".into()))
            .with_header("content-type", "text/xml")
            .with_body(format!("<GetCallerIdentityResponse><GetCallerIdentityResult><Account>{ACCOUNT}</Account><Arn>arn:aws:iam::{ACCOUNT}:role/Operations</Arn><UserId>test</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>"))
            .expect_at_least(times.unwrap_or(1))
            .expect_at_most(times.unwrap_or(usize::MAX))
            .create();
        VERIFIED.take();
        FIXTURE.set(Some((server.url(), "127.0.0.1:0".parse().unwrap())));
        Self { server, identity }
    }

    fn operation(&mut self, name: &str) -> Mock {
        self.server
            .mock("POST", "/")
            .match_header("x-amz-target", format!("AmazonSSM.{name}").as_str())
            .with_header("content-type", "application/x-amz-json-1.1")
    }

    fn start(&mut self, port: u16) -> Mock {
        self.operation("StartSession").match_body(Matcher::Json(json!({
            "Target":INSTANCE, "DocumentName":"AWS-StartSSHSession", "Parameters":{"portNumber":[port.to_string()]}
        })))
    }

    fn end(&mut self, count: usize) -> Mock {
        self.operation("TerminateSession")
            .match_body(Matcher::Json(json!({"SessionId":"test-session"})))
            .with_body("{}")
            .expect(count)
            .create()
    }
}

fn response(url: &str) -> String {
    json!({"SessionId":"test-session","StreamUrl":url,"TokenValue":"synthetic"}).to_string()
}

#[test]
fn gateway_is_bound_to_region_and_session_before_signing() {
    let _fixture = Fixture::new();
    let config = fixture_config(PROFILE, REGION).unwrap();
    worker().unwrap().block_on(async {
        let request = socket::request(&config, STREAM, "test-session")
            .await
            .unwrap();
        let headers = request.headers();
        assert!(headers["authorization"].is_sensitive());
        let auth = headers["authorization"].to_str().unwrap();
        assert!(auth.contains("/ap-northeast-1/ssmmessages/aws4_request"));
        assert!(!auth.contains("sec-websocket"));
        assert!(headers["x-amz-security-token"].is_sensitive());
        let signed = format!("{STREAM}&X-Amz-Signature=synthetic");
        let presigned = socket::request(&config, &signed, "test-session")
            .await
            .unwrap();
        assert!(!presigned.headers().contains_key("authorization"));
        for invalid in [
            STREAM.replace("wss:", "ws:"),
            STREAM.replace("ap-northeast-1", "us-west-2"),
            STREAM.replace("amazonaws.com", "amazonaws.com.invalid"),
            STREAM.replace("amazonaws.com", "amazonaws.com@other.invalid"),
            STREAM.replace("test-session", "other"),
            STREAM.replace("test-session", "../test-session"),
            format!("{STREAM}#fragment"),
        ] {
            assert!(socket::request(&config, &invalid, "test-session")
                .await
                .is_err());
        }
    });
}

#[test]
fn account_mismatch_or_cancel_stops_before_start_session() {
    let mut fixture = Fixture::new();
    let start = fixture.operation("StartSession").expect(0).create();
    assert_eq!(
        probe(PROFILE, "111122223333", REGION, INSTANCE, 22).unwrap_err(),
        MISMATCH
    );
    let result = worker()
        .unwrap()
        .block_on(open(PROFILE, ACCOUNT, REGION, INSTANCE, 22, &|| true));
    assert!(matches!(result, Err(reason) if reason.contains("cancelled")));
    fixture.identity.assert();
    start.assert();
}

#[test]
fn a_pool_of_iam_logins_checks_the_profile_once_until_it_is_forgotten() {
    const HOST: &str = "web-1.abcdefghijkl.ap-northeast-1.rds.amazonaws.com";
    let fixture = Fixture::checking(Some(3));
    let login = |account| rds_password(PROFILE, account, REGION, HOST, 5432, "frank");
    worker().unwrap().block_on(async {
        let pool = futures_util::future::join_all((0..16).map(|_| login(ACCOUNT))).await;
        assert!(pool.iter().all(Result::is_ok));
        assert_eq!(login("111122223333").await.unwrap_err(), MISMATCH);
        forget_identities();
        login(ACCOUNT).await.unwrap();
    });
    fixture.identity.assert();
}

#[test]
fn invalid_gateway_terminates_the_session_and_hides_the_response() {
    let mut fixture = Fixture::new();
    let start = fixture
        .start(22)
        .with_body(response("wss://other.invalid/private"))
        .create();
    let end = fixture.end(1);
    assert_eq!(
        probe(PROFILE, ACCOUNT, REGION, INSTANCE, 22).unwrap_err(),
        INVALID_DATA
    );
    start.assert();
    end.assert();
}

#[cfg(unix)]
mod agent;
#[cfg(unix)]
pub(crate) use agent::agent;

#[test]
fn cancelling_during_start_terminates_a_late_session() {
    let mut fixture = Fixture::new();
    let (received, mut started) = tokio::sync::mpsc::channel(1);
    let (resume, wait) = std::sync::mpsc::channel();
    let wait = std::sync::Mutex::new(wait);
    let start = fixture
        .start(22)
        .with_body_from_request(move |_| {
            received.try_send(()).unwrap();
            wait.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            response(STREAM).into_bytes()
        })
        .create();
    let end = fixture.end(1);
    worker().unwrap().block_on(async {
        tokio::select! {
            _ = open(PROFILE, ACCOUNT, REGION, INSTANCE, 22, &|| false) => panic!("unexpected tunnel"),
            received = timeout(Duration::from_secs(5), started.recv()) => assert_eq!(received.unwrap(), Some(())),
        }
        // The connection attempt has been dropped before AWS returned a session ID.
        resume.send(()).unwrap();
        timeout(Duration::from_secs(5), async {
            while !end.matched_async().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }).await.unwrap();
    });
    start.assert();
    end.assert();
}

#[test]
fn start_session_failure_is_not_retried_or_exposed() {
    let mut fixture = Fixture::new();
    let start = fixture
        .start(22)
        .with_status(500)
        .with_body(r#"{"message":"private details","__type":"InternalServerError"}"#)
        .expect(1)
        .create();
    let error = probe(PROFILE, ACCOUNT, REGION, INSTANCE, 22).unwrap_err();
    assert!(error.contains("ssm:StartSession"));
    assert!(!error.contains("private details"));
    start.assert();
}

fn ec2_page(fixture: &mut Fixture, owner: &str, name: &str, id: &str, more: bool) -> Mock {
    let next = if more {
        "<nextToken>page2</nextToken>"
    } else {
        ""
    };
    let action = if more {
        "Action=DescribeInstances"
    } else {
        "NextToken=page2"
    };
    fixture
        .server
        .mock("POST", "/")
        .match_header(
            "authorization",
            Matcher::Regex("/ap-northeast-1/ec2/aws4_request".into()),
        )
        .match_body(Matcher::Regex(action.into()))
        .with_header("content-type", "text/xml")
        .with_body(format!(
            r#"<DescribeInstancesResponse>
            <reservationSet><item><ownerId>{owner}</ownerId><instancesSet><item>
                <instanceId>{id}</instanceId>
                <instanceState><name>running</name></instanceState>
                <instanceType>t3.micro</instanceType>
                <placement><availabilityZone>ap-northeast-1a</availabilityZone></placement>
                <tagSet><item><key>Name</key><value>{name}</value></item></tagSet>
            </item></instancesSet></item></reservationSet>{next}
        </DescribeInstancesResponse>"#
        ))
        .create()
}

#[test]
fn inventory_loads_all_pages_and_maps_agent_status_by_instance() {
    let mut fixture = Fixture::new();
    let first = ec2_page(&mut fixture, ACCOUNT, "web-1", INSTANCE, true);
    let second = ec2_page(&mut fixture, ACCOUNT, "", "i-0123abcd", false);
    let agents = fixture
        .operation("DescribeInstanceInformation")
        .with_body(
            json!({"InstanceInformationList":[{"InstanceId":INSTANCE,"PingStatus":"Online"}]})
                .to_string(),
        )
        .create();
    let (owner, list) = instances(PROFILE, REGION).unwrap();
    assert_eq!(owner.account_id, ACCOUNT);
    first.assert();
    second.assert();
    agents.assert();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].name, "i-0123abcd");
    assert_eq!(list[0].ssm, Some(false));
    assert_eq!(list[1].ssm, Some(true));
    assert_eq!(list[1].tags, ["Name=web-1"]);
    assert_eq!(list[1].state, "running");
    assert_eq!(list[1].instance_type, "t3.micro");
    assert_eq!(list[1].zone, "ap-northeast-1a");
}

#[test]
fn missing_inventory_permission_preserves_ec2_with_unknown_status() {
    let mut fixture = Fixture::new();
    let _first = ec2_page(&mut fixture, ACCOUNT, "web-1", INSTANCE, true);
    let _second = ec2_page(&mut fixture, ACCOUNT, "", "i-0123abcd", false);
    let agents = fixture
        .operation("DescribeInstanceInformation")
        .with_status(403)
        .with_body("{}")
        .create();
    let (owner, list) = instances(PROFILE, REGION).unwrap();
    assert_eq!(owner.account_id, ACCOUNT);
    agents.assert();
    assert_eq!(list.len(), 2);
    assert!(list.iter().all(|row| row.ssm.is_none()));
}

#[test]
fn inventory_rejects_a_foreign_reservation() {
    let mut fixture = Fixture::new();
    let first = ec2_page(&mut fixture, "111122223333", "web-1", INSTANCE, true);
    assert_eq!(instances(PROFILE, REGION).unwrap_err(), MISMATCH);
    first.assert();
}

#[test]
fn leaving_sign_in_stops_the_device_grant() {
    let (stop, cancelled) = oneshot::channel();
    drop(stop);
    let result: Result<(), String> =
        sign_in(cancelled, async { panic!("cancelled grant was polled") });
    assert!(result.unwrap_err().contains("cancelled"));
}

#[test]
fn gateway_accepts_only_the_matching_partition_and_private_service() {
    let _fixture = Fixture::new();
    worker().unwrap().block_on(async {
        for (region, host) in [
            ("cn-north-1", "ssmmessages.cn-north-1.amazonaws.com.cn"),
            ("eusc-de-east-1", "ssmmessages.eusc-de-east-1.amazonaws.eu"),
            (
                REGION,
                "vpce-0123abcd.ssmmessages.ap-northeast-1.vpce.amazonaws.com",
            ),
            (REGION, "ssmmessages-fips.ap-northeast-1.api.aws"),
        ] {
            let config = fixture_config(PROFILE, region).unwrap();
            let url = format!("wss://{host}/v1/data-channel/test-session");
            socket::request(&config, &url, "test-session")
                .await
                .unwrap();
            let extra = format!("wss://extra.{host}/v1/data-channel/test-session");
            assert!(socket::request(&config, &extra, "test-session")
                .await
                .is_err());
        }
        let config = fixture_config(PROFILE, "cn-north-1").unwrap();
        assert!(socket::request(
            &config,
            &STREAM.replace(REGION, "cn-north-1"),
            "test-session"
        )
        .await
        .is_err());
    });
}

#[test]
fn expired_keys_are_replaced_for_cleanup_only_for_the_original_principal() {
    let mut fixture = Fixture::new();
    let end = fixture.end(1);
    let old = Credentials::new(
        "old",
        "synthetic",
        None,
        Some(std::time::UNIX_EPOCH),
        "fixture",
    );
    let config = fixture_config(PROFILE, REGION)
        .unwrap()
        .into_builder()
        .credentials_provider(SharedCredentialsProvider::new(old))
        .build();
    let mut owner = identity(PROFILE, REGION).unwrap();
    worker().unwrap().block_on(async {
        let arn = std::mem::replace(
            &mut owner.arn,
            format!("arn:aws:iam::{ACCOUNT}:role/ReadOnly"),
        );
        assert!(tunnel::terminate(&config, &owner, PROFILE, "test-session")
            .await
            .is_err());
        assert!(!end.matched_async().await);
        owner.arn = arn;
        tunnel::terminate(&config, &owner, PROFILE, "test-session")
            .await
            .unwrap();
    });
    end.assert();
}
