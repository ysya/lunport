//! Databases whose Google Cloud profiles differ, over the real REST clients and one token store: a fake Google answers each project only
//! to the access token of the gcloud folder its profile stands for, so a call made with another sign-in fails the test.

use super::*;
use crate::gcp::auth::FileStore;
use crate::gcp::cloudsql::RestSqlAdmin;
use crate::gcp::profiles::tests::{token_service, Computer, OPS};
use crate::gcp::rest::RestClient;
use crate::session::database_ports::tests::runs;
use mockito::{Matcher, Mock};
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;

const OTHER_ID: &str = "00000000000000d2";
const OTHER_PROJECT: &str = "acme-dev-654321";

/// A public key as the Admin API is given one, for rcgen to certify.
struct GivenKey(Vec<u8>);

impl GivenKey {
    fn read(pem: &str) -> GivenKey {
        GivenKey(rsa::RsaPublicKey::from_public_key_pem(pem).expect("a public key").to_pkcs1_der().unwrap().as_bytes().to_vec())
    }
}

impl rcgen::PublicKeyData for GivenKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_RSA_SHA256
    }
}

/// What Google is expected to be asked for `project` with the access token of `folder`: how often PAM is asked for the grant, which is
/// held, and how often the Admin API certifies a key. Everything asked with another token is answered 501, which no test expects.
struct Answers {
    grants: Mock,
    settings: Mock,
    certificates: Mock,
}

impl Answers {
    fn of(server: &mut mockito::Server, authority: &Arc<Authority>, project: &str, folder: &str, grants: usize, certificates: usize) -> Answers {
        let bearer = format!("Bearer access-{folder}");
        let instance = format!("/v1/projects/{project}/instances/orders-pg");
        let grant = json!({"grants": [{
            "name": "grants/held", "state": "ACTIVE", "requestedDuration": "1800s",
            "auditTrail": {"accessGrantTime": rfc3339(SystemTime::now() - 10 * MINUTE)},
        }]});
        let settings = json!({
            "serverCaCert": {"cert": authority.pem()},
            "ipAddresses": [{"type": "PRIMARY", "ipAddress": PUBLIC_IP}],
            "region": "asia-east1",
            "databaseVersion": "POSTGRES_16",
            "dnsName": dns_name(project),
        });
        let (signer, token) = (Arc::clone(authority), format!("access-{folder}"));
        Answers {
            grants: server
                .mock("GET", format!("/v1/projects/{project}/locations/global/entitlements/prod-operate/grants:search").as_str())
                .match_query(Matcher::Any)
                .match_header("authorization", bearer.as_str())
                .with_header("content-type", "application/json")
                .with_body(grant.to_string())
                .expect(grants)
                .create(),
            settings: server
                .mock("GET", format!("{instance}/connectSettings").as_str())
                .match_header("authorization", bearer.as_str())
                .with_header("content-type", "application/json")
                .with_body(settings.to_string())
                .expect(certificates)
                .create(),
            certificates: server
                .mock("POST", format!("{instance}:generateEphemeralCert").as_str())
                .match_header("authorization", bearer.as_str())
                // The token inside the certificate is what the instance signs the app in with.
                .match_body(Matcher::PartialJson(json!({"access_token": token})))
                .with_header("content-type", "application/json")
                .with_body_from_request(move |request| {
                    let asked: serde_json::Value = serde_json::from_slice(request.body().unwrap()).unwrap();
                    let mut params = CertificateParams::default();
                    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                    let cert = params.signed_by(&GivenKey::read(asked["public_key"].as_str().unwrap()), &*signer).unwrap();
                    json!({"ephemeralCert": {"cert": cert.pem()}}).to_string().into_bytes()
                })
                .expect(certificates)
                .create(),
        }
    }

    fn assert(&self) {
        self.grants.assert();
        self.settings.assert();
        self.certificates.assert();
    }
}

/// A computer whose default gcloud folder and whose folders `acme` and `other` are all signed in as the same email, with `acme` saved as a
/// profile, and the upstream over Google's REST clients and this computer's one token store.
struct Side {
    computer: Computer,
    server: mockito::ServerGuard,
    authority: Arc<Authority>,
    dialled: Arc<Mutex<Vec<ServerName<'static>>>>,
    _tokens: Vec<Mock>,
}

impl Side {
    fn new() -> Side {
        let folders = ["default", "acme", "other"];
        let computer = Computer::new(&folders);
        computer.profiles().save("acme", &computer.dir("acme"), false).unwrap();
        let mut server = mockito::Server::new();
        let tokens = token_service(&mut server, &folders);
        Side { computer, server, authority: Arc::new(authority()), dialled: Arc::default(), _tokens: tokens }
    }

    fn answers(&mut self, project: &str, folder: &str, grants: usize, certificates: usize) -> Answers {
        Answers::of(&mut self.server, &self.authority, project, folder, grants, certificates)
    }

    fn upstream(&self) -> CloudSqlUpstream {
        let profiles = self.computer.profiles();
        let store = Arc::new(FileStore::over(profiles.clone(), &format!("{}/token", self.server.url())));
        let dialled = Arc::clone(&self.dialled);
        let upstream = CloudSqlUpstream::new(
            Arc::new(RestClient::with_bases(store.clone(), &self.server.url(), &self.server.url())),
            Arc::new(RestSqlAdmin::with_base(store, &self.server.url())),
            Arc::default(),
            Arc::new(|_, _| Box::new(FakeOwner::default())),
            Arc::new(|| Ok(library())),
            Arc::new(|_, _, _| {}),
            Arc::new(FakeLink::new()),
        );
        CloudSqlUpstream {
            sign_in: Arc::new(move |who| profiles.sign_in(who)),
            dial: Arc::new(move |_, _, name: ServerName<'static>| -> BoxFuture<'static, io::Result<BoxStream>> {
                dialled.lock().unwrap().push(name);
                Box::pin(async {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(fake_cloud_sql(far, Answer::SignsIn, Arc::default(), Arc::default()));
                    Ok(Box::new(near) as BoxStream)
                })
            }),
            ..upstream
        }
    }

    fn dialled(&self) -> Vec<ServerName<'static>> {
        std::mem::take(&mut *self.dialled.lock().unwrap())
    }
}

/// The prod database as it was saved before there were profiles, which the default gcloud folder signs in to.
fn existing() -> SavedDatabase {
    SavedDatabase { account: Some(OPS.into()), ..guarded() }
}

/// A database of another organization, which the same email signs in to from the folder of the profile `acme`.
fn named() -> SavedDatabase {
    SavedDatabase { id: OTHER_ID.into(), project: OTHER_PROJECT.into(), profile: Some("acme".into()), ..existing() }
}

fn server_of(db: &SavedDatabase) -> ServerName<'static> {
    ServerName::try_from(dns_name(&db.project)).unwrap()
}

#[test]
fn a_database_of_the_default_profile_and_one_of_a_named_profile_run_at_the_same_time() {
    let mut side = Side::new();
    let answers = [side.answers(&existing().project, "default", 1, 1), side.answers(OTHER_PROJECT, "acme", 1, 1)];
    let ports = DatabasePorts::new(Arc::new(side.upstream()));
    // Both start at once: each is asked of Google as its own sign-in although the email is the same.
    std::thread::scope(|scope| {
        for db in [existing(), named()] {
            let ports = &ports;
            scope.spawn(move || running(ports, &db));
        }
    });
    let (first, second) = (runs(&ports, ID).port.unwrap(), runs(&ports, OTHER_ID).port.unwrap());
    assert_ne!(first, second);
    // Apps of both are signed in side by side, each to the instance of its own port, with what was had for it.
    let mut app = App::signed_in(first);
    assert_eq!(side.dialled(), [server_of(&existing())]);
    let mut other = App::signed_in(second);
    assert_eq!(side.dialled(), [server_of(&named())]);
    for _ in 0..2 {
        app.round_trip(b"select 1");
        other.round_trip(b"select 2");
    }
    // Stopping one leaves the other.
    ports.stop(OTHER_ID);
    app.round_trip(b"select 3");
    App::signed_in(first).round_trip(b"select 4");
    for asked in &answers {
        asked.assert();
    }
}

#[test]
fn a_profile_pointed_at_another_folder_or_removed_takes_what_was_had_for_it_along() {
    let mut side = Side::new();
    let (default, acme) = (side.answers(&existing().project, "default", 1, 1), side.answers(OTHER_PROJECT, "acme", 1, 1));
    let upstream = side.upstream();
    let cancel = CancelToken::default();
    let mut prepare = |db: &SavedDatabase| upstream.prepare(db, &cancel).map(|ready| ready.material);
    let first = prepare(&existing()).unwrap();
    let second = prepare(&named()).unwrap();
    assert_eq!((prepare(&existing()).unwrap(), prepare(&named()).unwrap()), (first, second), "both are kept for the next connections");
    acme.assert();

    // The same email from another folder is another sign-in: nothing had from the folder before is used for it.
    let other = side.answers(OTHER_PROJECT, "other", 1, 1);
    side.computer.profiles().save("acme", &side.computer.dir("other"), true).unwrap();
    let third = prepare(&named()).unwrap();
    assert!(third != second && third != first);
    other.assert();

    // Without a folder for the profile the connection is refused before Google is asked, and never made from the default folder.
    side.computer.profiles().remove("acme").unwrap();
    let refused = prepare(&named()).unwrap_err();
    assert!(matches!(&refused, NotReady::Refused(sentence) if sentence.contains("“acme”") && sentence.contains("choose its gcloud folder")), "{refused:?}");
    assert_eq!(prepare(&existing()).unwrap(), first, "the database of the default profile goes on with what it had");
    for asked in [&default, &acme, &other] {
        asked.assert();
    }
}
