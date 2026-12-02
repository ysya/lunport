//! The way to a saved database reached through a host of the library: one SSH session to that host, opened as connecting to the host opens
//! it (its jump hosts, its Google Cloud IAP route, the questions its login asks, the Privileged Access Manager grant it needs), and a local
//! forward on it from a port the system picks on 127.0.0.1 to the target the database is on: a Cloud SQL instance's private address on
//! Cloud SQL's port, or a server's host name and port, which the host resolves. A Cloud SQL database's connections dial their forward with
//! TLS, so Cloud SQL still takes only the client certificate it signed for them.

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

/// A forward a path keeps, and where it leads.
struct Forward {
    target: Target,
    forwarder: Box<dyn Forwarder>,
}

/// One session to the host a database is reached through, and the forward on it to the target the database is on: a database has one
/// target at a time. Dropping it stops the forward and closes the session on a thread of their own, which waits for the disconnect where nothing else waits:
/// a path may be dropped in async code.
pub(crate) struct HostPath {
    /// The host's alias as it was when the session opened, for the sentences that say what failed on the way.
    alias: String,
    /// Taken only when the path is dropped, by the thread that closes it.
    session: Option<Box<dyn Session>>,
    forward: Option<Forward>,
}

impl HostPath {
    /// The path over `session`, a session to the host `alias` names, with no forward yet.
    pub(crate) fn new(session: Box<dyn Session>, alias: String) -> HostPath {
        HostPath { alias, session: Some(session), forward: None }
    }

    pub(crate) fn alias(&self) -> &str {
        &self.alias
    }

    /// Whether it can carry connections: its session is alive, and its forward, if it has one, runs.
    pub(crate) fn alive(&self) -> bool {
        self.session_alive() && self.forward.as_ref().is_none_or(|forward| forward.forwarder.status().running)
    }

    /// The loopback port of a forward to Cloud SQL's port at `target` (`forward_to_host`).
    pub(crate) fn forward_to(&mut self, target: IpAddr) -> Result<u16, String> {
        self.forward_to_host(&target.to_string(), cloudsql_tls::PORT)
    }

    /// The loopback port of a forward to `port` on `host`: the one that runs, else one opened now from a port the system picks on
    /// 127.0.0.1. `host` goes to the SSH host as it is, which resolves a name itself. A forward that stopped, or that leads elsewhere, is
    /// stopped on a thread of its own, so that no listener is left behind. Opening one blocks briefly (the engine binds its listener), so
    /// it runs on a blocking thread.
    pub(crate) fn forward_to_host(&mut self, host: &str, port: u16) -> Result<u16, String> {
        let target: Target = (host.to_string(), port);
        if let Some(port) = self.port_of(&target) {
            return Ok(port);
        }
        if let Some(before) = self.forward.take() {
            close_later(Some(before.forwarder), None);
        }
        let session = self.session.as_ref().ok_or_else(|| SessionError::Closed.to_string())?;
        let spec = ForwardSpec { kind: ForwardKind::Local, bind_address: "127.0.0.1".into(), port: 0, target_host: target.0.clone(), target_port: target.1 };
        let forwarder = session.forward(&spec).map_err(|error| error.to_string())?;
        let local = forwarder.status().port;
        if local == 0 {
            close_later(Some(forwarder), None);
            return Err(NO_PORT.to_string());
        }
        self.forward = Some(Forward { target, forwarder });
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
        let target: Target = (target.to_string(), cloudsql_tls::PORT);
        self.forward.as_ref().filter(|forward| forward.target == target)?.forwarder.status().error
    }

    /// The loopback port of its forward to `target`, while the forward runs and the session lives.
    fn port_of(&self, target: &Target) -> Option<u16> {
        let status = self.forward.as_ref().filter(|forward| forward.target == *target)?.forwarder.status();
        (status.running && self.session_alive()).then_some(status.port)
    }

    fn session_alive(&self) -> bool {
        self.session.as_ref().is_some_and(|session| session.is_alive())
    }
}

impl Drop for HostPath {
    fn drop(&mut self) {
        close_later(self.forward.take().map(|forward| forward.forwarder), self.session.take());
    }
}

/// Stops `forwarder` and then closes `session`, on a thread of their own: closing waits for the disconnect to go out, for a few seconds on a
/// host that stopped answering. When no thread can be started they are dropped here instead, and a dropped forward stops and a dropped
/// session closes without waiting in async code.
fn close_later(forwarder: Option<Box<dyn Forwarder>>, session: Option<Box<dyn Session>>) {
    let closing = move || {
        if let Some(forwarder) = forwarder {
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

    /// A session to a host whose forwards each listen on a port of their own, counted from 40001, and run until they are stopped.
    #[derive(Default)]
    struct Forwarding {
        opened: std::sync::Mutex<Vec<(ForwardSpec, std::sync::Arc<std::sync::atomic::AtomicBool>)>>,
    }

    impl Forwarding {
        /// The targets it was asked to forward to, in order, and whether each forward was stopped.
        fn forwards(&self) -> Vec<(String, u16, bool)> {
            let opened = self.opened.lock().unwrap();
            opened.iter().map(|(spec, stopped)| (spec.target_host.clone(), spec.target_port, stopped.load(std::sync::atomic::Ordering::SeqCst))).collect()
        }
    }

    struct Listening {
        port: u16,
        stopped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl Forwarder for Listening {
        fn status(&self) -> crate::ssh::forward::ForwardStatus {
            let running = !self.stopped.load(std::sync::atomic::Ordering::SeqCst);
            crate::ssh::forward::ForwardStatus { running, port: self.port, connections: 0, error: None }
        }

        fn stop(&self) {
            self.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl Session for std::sync::Arc<Forwarding> {
        fn forward(&self, spec: &ForwardSpec) -> Result<Box<dyn Forwarder>, SessionError> {
            let mut opened = self.opened.lock().unwrap();
            let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            opened.push((spec.clone(), std::sync::Arc::clone(&stopped)));
            Ok(Box::new(Listening { port: 40000 + opened.len() as u16, stopped }))
        }

        fn shell(&self, _: crate::ssh::Pty) -> Result<Box<dyn crate::ssh::ShellChannel>, SessionError> {
            Err(SessionError::Channel("No shell.".into()))
        }

        fn exec(&self, _: &str, _: std::time::Duration, _: usize) -> Result<crate::ssh::ExecResult, SessionError> {
            Err(SessionError::Channel("No command.".into()))
        }

        fn is_alive(&self) -> bool {
            true
        }

        fn disconnect_reason(&self) -> Option<crate::ssh::DisconnectReason> {
            None
        }

        fn close(&self) {}
    }

    /// A path over a `Forwarding` session to web-1, and that session.
    fn forwarding() -> (HostPath, std::sync::Arc<Forwarding>) {
        let session = std::sync::Arc::new(Forwarding::default());
        (HostPath::new(Box::new(std::sync::Arc::clone(&session)), "web-1".into()), session)
    }

    /// Whether `done` holds within two seconds: a forward that is replaced is stopped on a thread of its own.
    fn soon(done: impl Fn() -> bool) -> bool {
        let end = Instant::now() + std::time::Duration::from_secs(2);
        while !done() {
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        true
    }

    /// A path serves one database, which has one target at a time: a forward to another target stops the one it had, so that no listener
    /// is left behind, and the port answered is the new forward's.
    #[test]
    fn a_new_target_replaces_the_forward() {
        let (mut path, session) = forwarding();
        assert_eq!(path.forward_to_host("db.example.com", 5432), Ok(40001));
        assert_eq!(path.forward_to_host("db.example.com", 6432), Ok(40002));
        assert!(soon(|| session.forwards()[0].2), "the first forward is stopped");
        assert_eq!(session.forwards(), vec![("db.example.com".into(), 5432, true), ("db.example.com".into(), 6432, false)], "exactly one is live");
        assert!(path.alive());
        assert_eq!(path.port_of(&("db.example.com".into(), 5432)), None);
        assert_eq!(path.port_of(&("db.example.com".into(), 6432)), Some(40002));
    }

    /// A Cloud SQL instance whose private address changed gets a forward to its new address, and the forward to the old one is stopped.
    #[test]
    fn a_changed_instance_address_replaces_the_forward() {
        let (mut path, session) = forwarding();
        let (before, after): (IpAddr, IpAddr) = ("198.51.100.10".parse().unwrap(), "198.51.100.11".parse().unwrap());
        assert_eq!(path.forward_to(before), Ok(40001));
        assert_eq!(path.forward_to(after), Ok(40002));
        assert!(soon(|| session.forwards()[0].2), "the forward to the old address is stopped");
        assert_eq!(session.forwards(), vec![("198.51.100.10".into(), 3307, true), ("198.51.100.11".into(), 3307, false)]);
        assert_eq!((path.port_for(before), path.port_for(after)), (None, Some(40002)));
    }

    /// A target asked for again gets the forward it has, and no other opens.
    #[test]
    fn the_same_target_reuses_the_forward() {
        let (mut path, session) = forwarding();
        assert_eq!(path.forward_to_host("db.example.com", 5432), Ok(40001));
        assert_eq!(path.forward_to_host("db.example.com", 5432), Ok(40001));
        assert_eq!(session.forwards(), vec![("db.example.com".into(), 5432, false)]);
        let ip: IpAddr = "198.51.100.10".parse().unwrap();
        assert_eq!(path.forward_to(ip), Ok(40002));
        assert_eq!(path.forward_to(ip), Ok(40002));
        assert_eq!(session.forwards().len(), 2);
    }
}
