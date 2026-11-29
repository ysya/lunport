//! The way to a saved database reached through a host of the library: one SSH session to that host, opened as connecting to the host opens
//! it (its jump hosts, its Google Cloud IAP route, the questions its login asks, the Privileged Access Manager grant it needs), and local
//! forwards on it from ports the system picks on 127.0.0.1 to the targets the database is on: a Cloud SQL instance's private address on
//! Cloud SQL's port, or a server's host name and port, which the host resolves. A Cloud SQL database's connections dial their forward with
//! TLS, so Cloud SQL still takes only the client certificate it signed for them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

use super::auth::{label, Owner, Reply};
use super::connect::{CancelToken, Connector};
use super::database_ports::NotReady;
use super::databases::DatabaseStep;
use super::protocol::{AiAsker, HostQuery, QuestionKind};
use crate::gcp::cloudsql_tls;
use crate::identity::thread_name;
use crate::mcp::records::ClientConfirmer;
use crate::ssh::forward::{ForwardKind, ForwardSpec, Forwarder};
use crate::ssh::{HopRef, Session, SessionError};
use crate::sync::databases::SavedDatabase;
use crate::sync::record_repository as repo;
use crate::sync::records_v3::SyncStateV3;

/// What a forward that reports no port is refused with.
const NO_PORT: &str = "No local port was opened for it.";
/// What opening a session to a host is refused with when the connection it is for was cancelled meanwhile.
const CANCELLED: &str = "The connection was cancelled.";

/// Opens a session to a host of the library.
pub(crate) trait HostLink: Send + Sync {
    /// Connects to the saved host `host_id` as connecting to that host does, asking `owner` what its login needs, until the session is
    /// open, the connect fails or `cancel` is set; a server key it asks about names `ai`, the AI client whose request starts the database
    /// (`None`: the person's start, and an app's connection). `Err` is the sentence of why no session was opened. It blocks (the network,
    /// the person's answers), so it runs on a blocking thread, never in async code.
    fn open(&self, host_id: &str, owner: &dyn Owner, cancel: &CancelToken, ai: Option<&AiAsker>) -> Result<Box<dyn Session>, String>;
}

/// The app's way to its hosts: the broker's connector, which a connection to a host opens its session with.
pub(crate) struct BrokerLink {
    pub app: tauri::AppHandle,
}

impl HostLink for BrokerLink {
    fn open(&self, host_id: &str, owner: &dyn Owner, cancel: &CancelToken, ai: Option<&AiAsker>) -> Result<Box<dyn Session>, String> {
        let broker = super::databases::started_broker(&self.app)?;
        open_on(&broker.connector(), host_id, owner, cancel, ai)
    }
}

/// `HostLink::open` over `base`, the connector a connection to the host opens its session with. For an AI client's start the server key
/// questions go to `base`'s window through `ClientConfirmer`, which names the client there as a tunnel the client starts does; otherwise
/// they are asked as `base` asks them.
pub(crate) fn open_on(base: &Connector<'_>, host_id: &str, owner: &dyn Owner, cancel: &CancelToken, ai: Option<&AiAsker>) -> Result<Box<dyn Session>, String> {
    let query = HostQuery::Id(host_id.to_string());
    let connected = match ai {
        Some(ai) => {
            let confirmer = ClientConfirmer::new(base.confirmer, ai.clone());
            Connector { confirmer: &confirmer, ..*base }.connect(&query, owner, cancel)
        }
        None => base.connect(&query, owner, cancel),
    };
    connected.map(|connected| connected.session).map_err(|failure| failure.text)
}

/// Where a forward leads: the host name or address the SSH host connects to, and the port there.
type Target = (String, u16);

/// One session to the host a database is reached through, and the forwards on it to the targets the database is on, one for each target.
/// Dropping it stops the forwards and closes the session on a thread of their own, which waits for the disconnect where nothing else waits:
/// a path may be dropped in async code.
pub(crate) struct HostPath {
    /// The host's alias as it was when the session opened, for the sentences that say what failed on the way.
    alias: String,
    /// Taken only when the path is dropped, by the thread that closes it.
    session: Option<Box<dyn Session>>,
    forwards: HashMap<Target, Box<dyn Forwarder>>,
}

impl HostPath {
    /// The path over `session`, a session to the host `alias` names, with no forward yet.
    pub(crate) fn new(session: Box<dyn Session>, alias: String) -> HostPath {
        HostPath { alias, session: Some(session), forwards: HashMap::new() }
    }

    pub(crate) fn alias(&self) -> &str {
        &self.alias
    }

    /// Whether it can carry connections: its session is alive, and every forward it keeps runs.
    pub(crate) fn alive(&self) -> bool {
        self.session_alive() && self.forwards.values().all(|forwarder| forwarder.status().running)
    }

    /// The loopback port of a forward to Cloud SQL's port at `target` (`forward_to_host`).
    pub(crate) fn forward_to(&mut self, target: IpAddr) -> Result<u16, String> {
        self.forward_to_host(&target.to_string(), cloudsql_tls::PORT)
    }

    /// The loopback port of a forward to `port` on `host`: the one that runs, else one opened now from a port the system picks on
    /// 127.0.0.1. `host` goes to the SSH host as it is, which resolves a name itself. A forward to the same target that stopped is stopped
    /// on a thread of its own and replaced; forwards to other targets stay. Opening one blocks briefly (the engine binds its listener), so
    /// it runs on a blocking thread.
    pub(crate) fn forward_to_host(&mut self, host: &str, port: u16) -> Result<u16, String> {
        let target: Target = (host.to_string(), port);
        if let Some(port) = self.port_of(&target) {
            return Ok(port);
        }
        if let Some(before) = self.forwards.remove(&target) {
            close_later(vec![before], None);
        }
        let session = self.session.as_ref().ok_or_else(|| SessionError::Closed.to_string())?;
        let spec = ForwardSpec { kind: ForwardKind::Local, bind_address: "127.0.0.1".into(), port: 0, target_host: target.0.clone(), target_port: target.1 };
        let forwarder = session.forward(&spec).map_err(|error| error.to_string())?;
        let local = forwarder.status().port;
        if local == 0 {
            close_later(vec![forwarder], None);
            return Err(NO_PORT.to_string());
        }
        self.forwards.insert(target, forwarder);
        Ok(local)
    }

    /// The loopback port of its forward to Cloud SQL's port at `target`, while the forward runs and the session lives. It only looks, so
    /// async code may ask.
    pub(crate) fn port_for(&self, target: IpAddr) -> Option<u16> {
        self.port_of(&(target.to_string(), cloudsql_tls::PORT))
    }

    /// The most recent error of a connection its forward to Cloud SQL's port at `target` carried, as the forward reports it: why the host
    /// could not reach the instance, when it could not.
    pub(crate) fn forward_error(&self, target: IpAddr) -> Option<String> {
        self.forwards.get(&(target.to_string(), cloudsql_tls::PORT))?.status().error
    }

    /// The loopback port of its forward to `target`, while the forward runs and the session lives.
    fn port_of(&self, target: &Target) -> Option<u16> {
        let status = self.forwards.get(target)?.status();
        (status.running && self.session_alive()).then_some(status.port)
    }

    fn session_alive(&self) -> bool {
        self.session.as_ref().is_some_and(|session| session.is_alive())
    }
}

impl Drop for HostPath {
    fn drop(&mut self) {
        close_later(self.forwards.drain().map(|(_, forwarder)| forwarder).collect(), self.session.take());
    }
}

/// Stops `forwarders` and then closes `session`, on a thread of their own: closing waits for the disconnect to go out, for a few seconds on
/// a host that stopped answering. When no thread can be started they are dropped here instead, and a dropped forward stops and a dropped
/// session closes without waiting in async code.
fn close_later(forwarders: Vec<Box<dyn Forwarder>>, session: Option<Box<dyn Session>>) {
    let closing = move || {
        for forwarder in forwarders {
            forwarder.stop();
        }
        if let Some(session) = session {
            session.close();
        }
    };
    let _ = std::thread::Builder::new().name(thread_name("database-path")).spawn(closing);
}

/// The alias of `host`, the library host `db` is reached through, as `library` holds it, or the sentence that it is no longer there.
pub(crate) fn host_alias(library: &SyncStateV3, db: &SavedDatabase, host: &str) -> Result<String, NotReady> {
    match repo::get_host(library, host) {
        Ok(view) => Ok(view.host.payload.alias),
        Err(_) => Err(NotReady::Failed(format!(
            "{} connects through a host that is no longer in your library. Choose another host in its settings.",
            label(&db.name)
        ))),
    }
}

/// Opens a session to `host`, the library host `alias` names, as connecting to that host does, and answers the path over it with no
/// forward yet. The questions its login asks go to `owner`, in the name of `ai`, the AI client whose request starts the database (`None`:
/// the person's start, and an app's connection); `step` is told `DatabaseStep::Grant` while the host's own Privileged Access Manager grant
/// is asked for, and `DatabaseStep::Connect` once that is answered. A session that opens although `cancel` was set meanwhile is closed. It
/// blocks for as long as the connect takes, the person's answers included, so it runs on a blocking thread.
pub(crate) fn open_host(
    link: &dyn HostLink,
    host: &str,
    alias: String,
    owner: &dyn Owner,
    cancel: &CancelToken,
    ai: Option<&AiAsker>,
    step: &(dyn Fn(DatabaseStep) + Sync),
) -> Result<HostPath, NotReady> {
    let opened = link.open(host, &Stepping { inner: owner, step }, cancel, ai);
    if cancel.is_cancelled() {
        // A session that opened anyway goes with a path of its own, which closes it.
        drop(opened.map(|session| HostPath::new(session, alias)));
        return Err(NotReady::Failed(CANCELLED.to_string()));
    }
    let session = opened.map_err(|sentence| NotReady::Failed(format!("Could not connect through {}: {sentence}", label(&alias))))?;
    Ok(HostPath::new(session, alias))
}

/// The owner a session to a database's host is opened with: while the host's login asks for its Privileged Access Manager grant, the
/// database is at `DatabaseStep::Grant`, and back at `DatabaseStep::Connect` once the question is answered. Everything else goes to the
/// owner it wraps as it came.
struct Stepping<'a> {
    inner: &'a dyn Owner,
    step: &'a (dyn Fn(DatabaseStep) + Sync),
}

impl Stepping<'_> {
    /// Asks the question `kind` with `ask`, at the grant step while it is a grant question.
    fn asking(&self, kind: QuestionKind, ask: impl FnOnce() -> Reply) -> Reply {
        if kind != QuestionKind::Grant {
            return ask();
        }
        (self.step)(DatabaseStep::Grant);
        let reply = ask();
        (self.step)(DatabaseStep::Connect);
        reply
    }
}

impl Owner for Stepping<'_> {
    fn ask(&self, kind: QuestionKind, text: &str, echo: bool, deadline: Option<Instant>) -> Reply {
        self.asking(kind, || self.inner.ask(kind, text, echo, deadline))
    }

    fn ask_at(&self, hop: &HopRef, kind: QuestionKind, text: &str, echo: bool, deadline: Option<Instant>) -> Reply {
        self.asking(kind, || self.inner.ask_at(hop, kind, text, echo, deadline))
    }

    fn answered_elsewhere(&self, kind: QuestionKind, reply: &Reply) {
        self.inner.answered_elsewhere(kind, reply);
    }

    fn host_key_notice(&self, text: &str) {
        self.inner.host_key_notice(text);
    }

    fn banner(&self, text: &str) {
        self.inner.banner(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::grants::GrantGates;
    use crate::session::protocol::Unreviewed;
    use crate::session::testing::{Decision, FakeConfirmer, FakeDirectory, FakeKeys, FakeOwner};
    use crate::ssh::fake::FakeEngine;
    use crate::ssh::{AuthMethod, HostKey};
    use crate::sync::slot_rules::test_keys;
    use crate::sync::testkit::MemKeychain;

    /// The server of web-1 presents another key than the one pinned for it. The window that asks about the changed key names the AI
    /// client whose request starts the database, and nobody when the person starts it; once the new key is accepted the session opens.
    #[test]
    fn a_changed_server_key_is_asked_in_the_name_of_whoever_starts_the_database() {
        let pinned = HostKey::from_openssh_line(test_keys::ECDSA_PUBLIC).unwrap();
        let claude = AiAsker { client: "Claude".into(), unreviewed: Some(Unreviewed::Database), grant: None };
        for ai in [Some(claude), None] {
            let directory = FakeDirectory::new().with_host("web-1", AuthMethod::Key { key_id: "k-plain".into() }).with_pin("web-1", pinned.clone());
            let (engine, keys, keychain, grants) = (FakeEngine::new(), FakeKeys::new(), MemKeychain::default(), GrantGates::default());
            let window = FakeConfirmer::deciding(vec![Decision::Trust]);
            let base = Connector { engine: &engine, directory: &directory, keys: &keys, keychain: &keychain, confirmer: &window, grants: &grants };
            let opened = open_on(&base, "id-web-1", &FakeOwner::default(), &CancelToken::default(), ai.as_ref());
            assert!(opened.is_ok(), "the session opens once the new key is accepted: {:?}", opened.err());
            let asked: Vec<_> = window.asked().into_iter().map(|question| (question.changed.map(|pin| pin.fingerprint), question.ai)).collect();
            assert_eq!(asked, [(Some(pinned.fingerprint.clone()), ai)]);
        }
    }

    /// A path keeps a forward for each target it is asked for: a second target opens a second forward and leaves the first running, and
    /// a target asked for again gets the forward it has.
    #[test]
    fn two_targets_get_two_forwards() {
        use crate::session::database_upstream::tests::{FakeLink, FORWARD_PORT};
        use crate::sync::databases::tests::ROUTE_HOST;
        let link = FakeLink::new();
        let session = link.open(ROUTE_HOST, &FakeOwner::default(), &CancelToken::default(), None).unwrap();
        let mut path = HostPath::new(session, "web-1".into());
        assert_eq!(path.forward_to_host("db.example.com", 5432), Ok(FORWARD_PORT));
        assert_eq!(path.forward_to("198.51.100.10".parse().unwrap()), Ok(FORWARD_PORT));
        assert_eq!(path.forward_to_host("db.example.com", 5432), Ok(FORWARD_PORT));
        assert_eq!(path.port_for("198.51.100.10".parse().unwrap()), Some(FORWARD_PORT));
        let to = |host: &str, port: u16| ForwardSpec { kind: ForwardKind::Local, bind_address: "127.0.0.1".into(), port: 0, target_host: host.into(), target_port: port };
        assert_eq!(link.end(0).forwards(), vec![to("db.example.com", 5432), to("198.51.100.10", 3307)], "one forward for each target");
        assert!(path.alive(), "both forwards run");
    }
}
