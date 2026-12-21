//! `Reach` tried against servers on literal addresses and a name that never resolves, and against scripted sessions to the library's hosts.

use super::*;
use crate::session::database_upstream::tests::{library, soon, FakeLink, FORWARD_PORT};
use crate::session::protocol::QuestionKind;
use crate::session::testing::FakeOwner;
use crate::ssh::forward::{ForwardKind, ForwardSpec};
use crate::sync::databases::tests::{postgres, state, ROUTE_HOST};
use crate::sync::databases::DatabaseNetwork;

const ID: &str = "00000000000000d1";

/// `postgres(ID)` on the server `host`, reached directly.
fn on(host: &str) -> SavedDatabase {
    let mut database = postgres(ID);
    database.server.as_mut().unwrap().host = host.into();
    database
}

/// `postgres(ID)`, on `db.example.com`, reached through `web-1`.
fn through_web() -> SavedDatabase {
    SavedDatabase { network: DatabaseNetwork::Private, via_host: Some(ROUTE_HOST.into()), ..postgres(ID) }
}

/// A way to servers over `link`, with `web-1` in the library.
fn reach(link: &Arc<FakeLink>) -> Reach {
    Reach::new(Arc::clone(link) as Arc<dyn HostLink>, Arc::new(|| Ok(library())))
}

/// Opens `db` with the person's owner, recording the steps it is told.
fn open(reach: &Reach, db: &SavedDatabase) -> (Result<Endpoint, NotReady>, Vec<DatabaseStep>) {
    let steps = Mutex::new(Vec::new());
    let opened = reach.open(db, &FakeOwner::default(), &CancelToken::default(), None, &|step| steps.lock().unwrap().push(step));
    (opened, steps.into_inner().unwrap())
}

#[test]
fn direct_resolves_the_address() {
    let link = Arc::new(FakeLink::new());
    let (opened, steps) = open(&reach(&link), &on("203.0.113.10"));
    assert_eq!(opened, Ok(Endpoint { addrs: vec!["203.0.113.10:5432".parse().unwrap()], server_name: "203.0.113.10".into(), private: false }));
    assert!(link.opened().is_empty() && steps.is_empty(), "no host is asked");
}

#[test]
fn loopback_is_private() {
    let link = Arc::new(FakeLink::new());
    for host in ["127.0.0.1", "::1", "localhost"] {
        let endpoint = open(&reach(&link), &on(host)).0.unwrap();
        assert!(!endpoint.addrs.is_empty(), "{host}");
        assert!(endpoint.addrs.iter().all(|addr| addr.ip().is_loopback() && addr.port() == 5432), "{host}: {endpoint:?}");
        assert!(endpoint.private, "{host}");
        assert_eq!(endpoint.server_name, host);
    }
}

#[test]
fn direct_keeps_every_address_in_order() {
    let addrs: Vec<SocketAddr> = ["[::1]:5432", "127.0.0.1:5432"].iter().map(|addr| addr.parse().unwrap()).collect();
    let endpoint = direct("localhost", addrs.clone()).unwrap();
    assert_eq!(endpoint, Endpoint { addrs: addrs.clone(), server_name: "localhost".into(), private: true }, "every address is loopback");
    // A name with several addresses on the network keeps them all, in the resolver's order.
    let several: Vec<SocketAddr> = ["203.0.113.11:5432", "203.0.113.10:5432", "[2001:db8::7]:5432"].iter().map(|addr| addr.parse().unwrap()).collect();
    assert_eq!(direct("db.example.com", several.clone()).unwrap().addrs, several);
    // `localhost` resolves to every loopback address this computer gives it.
    let resolved: Vec<SocketAddr> = ("localhost", 5432).to_socket_addrs().unwrap().collect();
    let link = Arc::new(FakeLink::new());
    assert_eq!(open(&reach(&link), &on("localhost")).0.unwrap().addrs, resolved);
}

#[test]
fn a_name_with_a_loopback_and_another_address_is_not_private() {
    for order in [["127.0.0.1:5432", "203.0.113.10:5432"], ["203.0.113.10:5432", "[::1]:5432"]] {
        let addrs: Vec<SocketAddr> = order.iter().map(|addr| addr.parse().unwrap()).collect();
        let endpoint = direct("db.example.com", addrs).unwrap();
        assert!(!endpoint.private, "{order:?}");
    }
}

#[test]
fn a_name_with_no_address_is_not_found() {
    assert_eq!(direct("db.example.com", Vec::new()), Err(NotReady::Failed("Lunport could not find db.example.com.".into())));
}

#[test]
fn unknown_name_is_unreachable() {
    let server = on("db.invalid").server.unwrap();
    let missing = without_host(&server, |_, _| Err(std::io::ErrorKind::NotFound.into()));
    assert_eq!(missing, Err(NotReady::Failed("Lunport could not find db.invalid.".into())));
}

#[test]
fn rds_ssm_bypasses_local_dns_and_preserves_the_tls_name() {
    let mut db = crate::sync::databases::tests::rds("web-1");
    let server = db.server.as_mut().unwrap();
    server.rds.as_mut().unwrap().ssm_instance = Some("i-0123456789abcdef0".into());
    let endpoint = without_host(server, |_, _| panic!("unexpected local DNS")).unwrap();
    assert_eq!(endpoint.server_name, server.host);
    assert!(endpoint.addrs.is_empty() && endpoint.private);
}

#[test]
fn through_a_host_forwards_to_the_named_target() {
    let link = Arc::new(FakeLink::new());
    let (opened, steps) = open(&reach(&link), &through_web());
    let loopback = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), FORWARD_PORT);
    assert_eq!(opened, Ok(Endpoint { addrs: vec![loopback], server_name: "db.example.com".into(), private: true }));
    assert_eq!(link.opened(), vec![ROUTE_HOST.to_string()]);
    // The name goes to the host as it is saved: the host resolves it.
    let forward = ForwardSpec { kind: ForwardKind::Local, bind_address: "127.0.0.1".into(), port: 0, target_host: "db.example.com".into(), target_port: 5432 };
    assert_eq!(link.end(0).forwards(), vec![forward]);
    assert_eq!(steps, vec![DatabaseStep::Connect]);
}

#[test]
fn a_second_open_reuses_the_session() {
    let link = Arc::new(FakeLink::new());
    let reach = reach(&link);
    let first = open(&reach, &through_web()).0.unwrap();
    let (second, steps) = open(&reach, &through_web());
    assert_eq!(second, Ok(first));
    assert_eq!(link.opened().len(), 1, "one session");
    assert_eq!(link.end(0).forwards().len(), 1, "and one forward on it");
    assert!(steps.is_empty(), "no session opened the second time");
    // A session that died is opened anew.
    link.end(0).lose();
    open(&reach, &through_web()).0.unwrap();
    assert_eq!(link.opened().len(), 2);
    assert!(soon(|| link.end(0).closed()), "the dead one is closed");
}

#[test]
fn close_ends_the_session() {
    let link = Arc::new(FakeLink::new());
    let reach = reach(&link);
    open(&reach, &through_web()).0.unwrap();
    reach.close();
    assert!(soon(|| link.end(0).closed()), "the session is closed");
    assert!(link.end(0).stopped(), "after its forward was stopped");
    open(&reach, &through_web()).0.unwrap();
    assert_eq!(link.opened().len(), 2, "the next open opens a new one");
    // Closing a direct way, or one never opened, does nothing.
    Reach::new(Arc::clone(&link) as Arc<dyn HostLink>, Arc::new(|| Ok(library()))).close();
}

#[test]
fn turning_direct_closes_the_host_path() {
    let link = Arc::new(FakeLink::new());
    let reach = reach(&link);
    open(&reach, &through_web()).0.unwrap();
    // The record changes to the direct route: the session to the host, and the forward on it that any program here could reach, go.
    let endpoint = open(&reach, &on("127.0.0.1")).0.unwrap();
    assert_eq!(endpoint.addrs, vec!["127.0.0.1:5432".parse::<SocketAddr>().unwrap()], "the server itself is dialled");
    assert!(soon(|| link.end(0).closed()), "the session is closed");
    assert!(link.end(0).stopped(), "after its forward was stopped");
    assert_eq!(link.opened().len(), 1, "no session is opened for the direct route");
}

#[test]
fn a_hosts_grant_question_reports_the_grant_step() {
    let link = Arc::new(FakeLink::new());
    link.asking(QuestionKind::Grant);
    let (opened, steps) = open(&reach(&link), &through_web());
    assert!(opened.is_ok(), "{opened:?}");
    assert_eq!(steps, vec![DatabaseStep::Connect, DatabaseStep::Grant, DatabaseStep::Connect]);
}

#[test]
fn a_cancelled_open_closes_the_session() {
    let link = Arc::new(FakeLink::new());
    link.cancelling();
    let (opened, _) = open(&reach(&link), &through_web());
    assert_eq!(opened, Err(NotReady::Failed("The connection was cancelled.".into())));
    assert_eq!(link.opened().len(), 1);
    assert!(soon(|| link.end(0).closed()), "the session that opened anyway is closed");
}

#[test]
fn a_host_no_longer_in_the_library_is_named() {
    let link = Arc::new(FakeLink::new());
    let reach = Reach::new(Arc::clone(&link) as Arc<dyn HostLink>, Arc::new(|| Ok(state())));
    let error = open(&reach, &through_web()).0.unwrap_err();
    assert_eq!(error, NotReady::Failed("Orders connects through a host that is no longer in your library. Choose another host in its settings.".into()));
    assert!(link.opened().is_empty());
}
