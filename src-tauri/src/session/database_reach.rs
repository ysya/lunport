//! Direct TCP resolves the endpoint here. SSH and RDS Session Manager forwarding
//! leave resolution to the remote host.

use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};

use super::auth::{label, Owner};
use super::connect::CancelToken;
use super::database_path::{host_alias, open_host, HostLink, HostPath};
use super::database_ports::{locked, NotReady};
use super::databases::DatabaseStep;
use super::protocol::AiAsker;
use crate::sync::databases::SavedDatabase;
use crate::sync::records_v3::SyncStateV3;

/// What a database that is not a server is refused with.
const NOT_A_SERVER: &str = "This database is not a PostgreSQL or MySQL server.";
/// Why a server reached through a host gets no forward when the way to it was closed while its session opened.
const PATH_CLOSED: &str = "The connection to the host closed. Connect again.";

/// The library as it is now, whose hosts a server may be reached through.
type Library = Arc<dyn Fn() -> Result<SyncStateV3, String> + Send + Sync>;

/// Where to open TCP for a database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Endpoint {
    /// The addresses to try, in order (empty for SSM, which resolves remotely): every address the server's name resolves to, in the order the resolver gave them, or
    /// `127.0.0.1` and the port of the forward through the host the server is reached through.
    pub addrs: Vec<SocketAddr>,
    /// The server's host name as the record holds it, which TLS names and checks the server's certificate against.
    pub server_name: String,
    /// Whether the connection stays off the network between here and the host: a server whose every address is a loopback address, or
    /// one reached through a host.
    pub private: bool,
}

/// The session to the host a database is reached through, and the host it goes to.
struct Through {
    host: String,
    path: HostPath,
}

/// The way to one saved server: directly, or through the library host it is reached through. Through a host it keeps one session to that
/// host, opened as connecting to the host opens it, while that session lives and until `close`, and a forward on it from a port the
/// system picks on 127.0.0.1 to the server. While the path is open any program on this computer can connect to that port,
/// so the server's own sign-in is what protects it.
pub(crate) struct Reach {
    link: Arc<dyn HostLink>,
    library: Library,
    /// Held while the session to the host opens, so that two opens share one session. Never held by `close`, so closing does not wait
    /// for the person to answer the host's questions.
    opening: Mutex<()>,
    path: Mutex<Option<Through>>,
}

impl Reach {
    /// The way to a server over `link`, which opens sessions to the hosts `library` holds.
    pub(crate) fn new(link: Arc<dyn HostLink>, library: Library) -> Self {
        Reach { link, library, opening: Mutex::new(()), path: Mutex::new(None) }
    }

    /// Where to open TCP for `db`, a saved server. A server reached directly is resolved here, every address kept; one reached through
    /// a host gets a forward on the session to that host, which is opened now unless one lives. The questions of the host's login are put
    /// to `owner` in the name of `ai`, the AI client whose request starts the database (`None`: the person's), and `step` hears
    /// `DatabaseStep::Connect` before a session to the host opens (and `DatabaseStep::Grant` while the host's own grant is asked for).
    /// It blocks (name resolution, the host's login and its questions), so it runs on a blocking thread.
    pub(crate) fn open(
        &self,
        db: &SavedDatabase,
        owner: &dyn Owner,
        cancel: &CancelToken,
        ai: Option<&AiAsker>,
        step: &(dyn Fn(DatabaseStep) + Sync),
    ) -> Result<Endpoint, NotReady> {
        let server = db.server.as_ref().ok_or_else(|| NotReady::Failed(NOT_A_SERVER.to_string()))?;
        let Some(host) = db.route_host() else {
            // A database saved anew to be reached directly lets go of the session to the host it went through, and of the forward on it,
            // which any program on this computer could otherwise still connect to.
            self.close();
            return without_host(server, |host, port| (host, port).to_socket_addrs().map(Iterator::collect));
        };
        let _opening = locked(&self.opening);
        let live = {
            let mut path = locked(&self.path);
            if path.as_ref().is_some_and(|through| through.host != host || !through.path.alive()) {
                drop(path.take());
            }
            path.is_some()
        };
        if !live {
            step(DatabaseStep::Connect);
            let library = (self.library)().map_err(NotReady::Failed)?;
            let alias = host_alias(&library, db, host)?;
            let opened = open_host(self.link.as_ref(), host, alias, owner, cancel, ai, step)?;
            *locked(&self.path) = Some(Through { host: host.to_string(), path: opened });
        }
        let mut path = locked(&self.path);
        // Only `close` takes the path away meanwhile.
        let through = path.as_mut().ok_or_else(|| NotReady::Failed(PATH_CLOSED.to_string()))?;
        let forwarded = through.path.forward_to_host(&server.host, server.port);
        let port = forwarded.map_err(|reason| NotReady::Failed(format!("Could not reach {}:{} through {}: {reason}", server.host, server.port, label(through.path.alias()))))?;
        Ok(Endpoint { addrs: vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)], server_name: server.host.clone(), private: true })
    }

    /// Closes the session to the host, if one was opened. An open under way is not stopped by it: the open's cancel token stops that, and
    /// closes the session it was opening.
    pub(crate) fn close(&self) {
        drop(locked(&self.path).take());
    }
}

// SSM resolves on the managed instance. It must never use local DNS or
// fall back to a direct TCP connection, even when SSM fails to start.
fn without_host(
    server: &crate::sync::databases::ServerTarget,
    resolve: impl FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>>,
) -> Result<Endpoint, NotReady> {
    if server.rds.as_ref().is_some_and(|target| target.ssm_instance.is_some()) {
        return Ok(Endpoint { addrs: vec![], server_name: server.host.clone(), private: true });
    }
    direct(&server.host, resolve(&server.host, server.port).unwrap_or_default())
}

/// Where to open TCP for a server reached directly under the name `host`, which resolved to `addrs`. It stays off the network only when
/// every address is a loopback address: a name that also resolves to another may be dialled there. A name that resolved to no address
/// is not found.
fn direct(host: &str, addrs: Vec<SocketAddr>) -> Result<Endpoint, NotReady> {
    if addrs.is_empty() {
        return Err(NotReady::Failed(format!("Lunport could not find {host}.")));
    }
    let private = addrs.iter().all(|addr| addr.ip().is_loopback());
    Ok(Endpoint { addrs, server_name: host.to_string(), private })
}

#[cfg(test)]
#[path = "database_reach_tests.rs"]
mod tests;
