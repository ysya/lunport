//! The session broker: it serves the clients that connect to the local IPC socket, one session per connection.
//! A connection says `hello`, asks for a shell (`open_shell`), and owns the session from then on: what the login needs is asked of it,
//! its keystrokes and resizes go to the shell, and when it goes away the session is closed. The connection's own thread reads it; a
//! second thread connects and pumps the shell. No read timeout applies once `open_shell` has arrived: an idle shell stays open for as
//! long as its terminal does. A session is in the broker's table from `open_shell` on, connecting and open alike, so that the app sees
//! it and, when it quits, can end it and tell its client why.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use super::auth::{KeyStore, Owner, Reply};
use super::connect::{CancelToken, ConnectFailure, Connector, HostKeyConfirmer, CANCELLED};
use super::grants::GrantGates;
use super::directory::HostDirectory;
use super::protocol::{decode, kinds, read_frame, write_control, write_data, ClientKind, ClientMessage, Event, Frame, FrameError, HostQuery, Question, QuestionKind, ServerMessage, TmuxTarget, PROTOCOL_VERSION};
use super::link_health::Pace;
use super::relay::{run_terminal, tell, tell_all, ChannelRequest, ClientLink, ShellControl, SETTLE};
use crate::ipc::peer::{self, ProcInfo};
use crate::ipc::server::{Handler, Stream};
use crate::ssh::{Hop, HostId, Pty, SshEngine, Target};
use crate::sync::env::Keychain;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How long a new connection may take for each of its first two messages, `hello` and `open_shell`.
pub(crate) const HELLO_WAIT: Duration = Duration::from_secs(10);

/// How long the app waits in `end_all` when it quits, so that a shell that has not printed anything yet is still told why its session
/// ended. Such a shell is closed, and only then its client told, once it has printed something or `SETTLE` has passed since it opened (a
/// channel closed before its prompt can strand a process on a macOS sshd): a wait of `SETTLE` itself can run out just before the client
/// is told, so this is `SETTLE` and two seconds more, for closing the shell and the connection and telling the client. A shell that is
/// still being opened when the app quits may need longer than this (`end_all` says what becomes of its client).
pub const QUIT_WAIT: Duration = SETTLE.saturating_add(Duration::from_secs(2));

/// The sentence a client is told when the app quits under its session.
pub fn quit_reason(alias: &str) -> String {
    format!("Lunport quit, so the connection to {alias} was closed.")
}

/// Where a session is: asking the client what the login needs and connecting, or open (its shell is being opened, or is open).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    Connecting,
    Open,
}

/// A session, for the app (it keeps running while there are some, and ends them when it quits) and, in a later version, for the list of
/// sessions. It is in the table from the moment the client asked for a shell, not only once the connection is made: a client
/// at a question, or at the host key window, has a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: u64,
    /// The saved host's alias; until the connect has looked the host up (`Connecting`), what the client asked for.
    pub alias: String,
    /// `None` until the connect has looked the host up, unless the client asked for the host by its id.
    pub host_id: Option<HostId>,
    pub state: SessionState,
    /// Who asked for it: the process chain of the client, outermost first, without Lunport's own executable; `None` when it
    /// could not be told. Recorded with the session.
    pub requested_by: Option<Vec<String>>,
    /// When the client asked for the shell.
    pub started_at_ms: u64,
}

/// What the connection's thread and the session's thread share for one session, and what the table keeps of it for `end_all`.
#[derive(Clone)]
struct Conn {
    id: u64,
    link: Arc<FrameLink>,
    /// A handle on the connection, to close it with (`hang_up`).
    closer: Arc<Stream>,
    owner: Arc<ConnectionOwner>,
    control: Arc<ShellControl>,
    cancel: CancelToken,
    requester_id:Option<String>,
}

enum TerminalRequest {
    Shell(Pty),
    Tmux(Receiver<TmuxTarget>),
}

/// Who has given the client of a session that was still being connected the outcome of the connect. Whoever comes second leaves it
/// alone, so the client is told once. (An open session is told by the relay.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    No,
    /// `end_all` is telling it that the app is quitting. The telling thread closes the connection too, once it has written that (the
    /// client reads it before it reads the end of the stream), and only then takes the session out of the table: `end_all` returns when
    /// the table is empty, and every client it ended has to have been told by then. The session's own thread leaves the entry alone.
    ByEndAll,
    /// The session's thread told it why the connect failed.
    BySession,
}

struct Entry {
    info: SessionInfo,
    told: Told,
    conn: Conn,
}

#[derive(Default)]
struct Table {
    entries: BTreeMap<u64, Entry>,
    /// `end_all` has started: the app is quitting, and no session is started any more.
    quitting: bool,
    mcp: BTreeMap<u64, CancelToken>,
    deployments: BTreeMap<u64, CancelToken>,
    tunnels: BTreeMap<u64, CancelToken>,
}

/// Whether a session a client asks for may be opened at all, decided before anything connects. The endpoint that terminals outside
/// the app reach sets one: a program there only has to be Lunport's own executable, which any program of the same user can run.
pub trait Admission: Send + Sync {
    /// Decides for the resolved `target`. `waiting` is called when the person is being asked, so that the client can say so. Blocks
    /// until the answer, and returns early once `cancel` is set. Called on the session's thread, never while a lock is held.
    fn admit(&self, target: &Target, waiting: &dyn Fn(), cancel: &CancelToken) -> Admitted;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admitted {
    Yes,
    /// The person said no.
    Refused,
    /// Nobody answered in time, or the question was withdrawn.
    Unanswered,
}

/// What the terminal is told while the person is asked in Lunport, and how a session that was not admitted ends.
pub const ADMISSION_WAITING: &str = "Waiting for you to allow this connection in Lunport.";
pub const ADMISSION_REFUSED: &str = "This connection was not allowed in Lunport.";
pub const ADMISSION_UNANSWERED: &str = "Nobody answered in Lunport, so the connection was not opened.";
pub const ADMISSION_CHANGED: &str = "This host was changed while Lunport was asking, so the connection was not opened. Run the command again.";

/// Where a target leads, by which way and as whom: what a person is shown of it, and what they allow.
fn route_of(target: &Target) -> Vec<(crate::ssh::HopRef, crate::ssh::Transport)> {
    target.hops.iter().map(|hop| (hop.reference(), hop.transport.clone())).collect()
}

/// The broker. One per app; its handler serves the IPC socket.
pub type McpHandler = Arc<dyn Fn(&Connector<'_>, &str, &serde_json::Value, crate::mcp::RequestContext, &CancelToken) -> Result<serde_json::Value,String> + Send + Sync>;
type AuthenticationOwnerFactory = Arc<dyn Fn(u64, CancelToken) -> Arc<dyn Owner> + Send + Sync>;
pub struct Broker {
    mcp: Mutex<Option<McpHandler>>,
    authentication_owner: Mutex<Option<AuthenticationOwnerFactory>>,
    admission: Mutex<Option<Arc<dyn Admission>>>,
    /// One grant request at a time for each grant several connections may need. Shared with the saved databases' ports (`grants`).
    grants: Arc<GrantGates>,
    audit:Mutex<Option<Arc<dyn Fn(crate::mcp::McpAuditEntry)+Send+Sync>>>,
    engine: Arc<dyn SshEngine>,
    directory: Arc<dyn HostDirectory>,
    keys: Arc<dyn KeyStore>,
    keychain: Arc<dyn Keychain>,
    confirmer: Arc<dyn HostKeyConfirmer>,
    /// How long a new connection may take for each of `hello` and `open_shell`.
    hello_wait: Duration,
    table: Mutex<Table>,
    /// Notified whenever a session leaves the table (`end_all` waits on it).
    changed: Condvar,
    next_id: AtomicU64,
}

pub(crate) struct DeploymentRegistration<'a> { broker: &'a Broker, id: u64 }
pub(crate) struct TunnelRegistration { broker: Arc<Broker>, id: u64 }
impl Drop for TunnelRegistration {
    fn drop(&mut self) { locked(&self.broker.table).tunnels.remove(&self.id); self.broker.changed.notify_all(); }
}
impl Drop for DeploymentRegistration<'_> {
    fn drop(&mut self) {
        locked(&self.broker.table).deployments.remove(&self.id);
        self.broker.changed.notify_all();
    }
}

impl Broker {
    pub fn new(
        engine: Arc<dyn SshEngine>,
        directory: Arc<dyn HostDirectory>,
        keys: Arc<dyn KeyStore>,
        keychain: Arc<dyn Keychain>,
        confirmer: Arc<dyn HostKeyConfirmer>,
    ) -> Arc<Broker> {
        Broker::with_hello_wait(engine, directory, keys, keychain, confirmer, HELLO_WAIT)
    }

    /// The same, with another time for a new connection to say `hello` and `open_shell` (the tests do not wait ten seconds).
    fn with_hello_wait(
        engine: Arc<dyn SshEngine>,
        directory: Arc<dyn HostDirectory>,
        keys: Arc<dyn KeyStore>,
        keychain: Arc<dyn Keychain>,
        confirmer: Arc<dyn HostKeyConfirmer>,
        hello_wait: Duration,
    ) -> Arc<Broker> {
        Self::with_grant_gates(engine, directory, keys, keychain, confirmer, hello_wait, Arc::default())
    }

    pub(crate) fn with_grant_gates(
        engine: Arc<dyn SshEngine>,
        directory: Arc<dyn HostDirectory>,
        keys: Arc<dyn KeyStore>,
        keychain: Arc<dyn Keychain>,
        confirmer: Arc<dyn HostKeyConfirmer>,
        hello_wait: Duration,
        grants: Arc<GrantGates>,
    ) -> Arc<Broker> {
        Arc::new(Broker {
            mcp: Mutex::new(None),
            authentication_owner: Mutex::new(None),
            admission: Mutex::new(None),
            grants,
            audit:Mutex::new(None),
            engine,
            directory,
            keys,
            keychain,
            confirmer,
            hello_wait,
            table: Mutex::new(Table::default()),
            changed: Condvar::new(),
            next_id: AtomicU64::new(0),
        })
    }

    /// Human deployment reuses the same directory, key store and host-key policy without MCP grants.
    /// Clone the broker out of AppState before calling; the returned connector borrows only this broker.
    pub fn connector(&self) -> Connector<'_> {
        Connector {engine:self.engine.as_ref(),directory:self.directory.as_ref(),keys:self.keys.as_ref(),keychain:self.keychain.as_ref(),confirmer:self.confirmer.as_ref(),grants:&self.grants}
    }

    /// The gates on grant requests that `connector()` lends to hosts. A saved database that needs a grant goes through the same ones, so
    /// that it asks once together with the connections that need that very grant.
    pub(crate) fn grants(&self) -> Arc<GrantGates> {
        Arc::clone(&self.grants)
    }

    /// Human deployments and file operations participate in the quit barrier without consulting MCP policy.
    pub(crate) fn register_deployment(&self, cancel: CancelToken) -> Result<DeploymentRegistration<'_>, String> {
        let mut table = locked(&self.table);
        if table.quitting { cancel.cancel(); return Err("The application is quitting.".into()); }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        table.deployments.insert(id, cancel);
        Ok(DeploymentRegistration { broker: self, id })
    }

    pub(crate) fn register_tunnel(self: &Arc<Self>, cancel: CancelToken) -> Result<TunnelRegistration, String> {
        let mut table = locked(&self.table);
        if table.quitting { cancel.cancel(); return Err("The application is quitting.".into()); }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        table.tunnels.insert(id, cancel);
        Ok(TunnelRegistration { broker: Arc::clone(self), id })
    }

    pub fn set_audit(&self,callback:Arc<dyn Fn(crate::mcp::McpAuditEntry)+Send+Sync>){*locked(&self.audit)=Some(callback);}
    pub fn set_mcp_handler(&self, handler:McpHandler) { *locked(&self.mcp)=Some(handler); }
    /// Desktop sessions use the same native questions as deployment; standalone brokers retain terminal prompts.
    pub fn set_authentication_owner(&self, factory: AuthenticationOwnerFactory) {
        *locked(&self.authentication_owner) = Some(factory);
    }

    /// Every session this broker opens waits for `admission` first. A broker without one opens what it is asked for.
    pub fn set_admission(&self, admission: Arc<dyn Admission>) {
        *locked(&self.admission) = Some(admission);
    }

    /// The IPC server's handler: each connection is served on the thread the server gives it.
    pub fn handler(self: &Arc<Broker>) -> Handler {
        let broker = Arc::clone(self);
        Arc::new(move |stream, pid| broker.serve(stream, pid))
    }

    /// The sessions there are now, oldest first: those being connected as well as those that are open.
    pub fn sessions(&self) -> Vec<SessionInfo> {
        locked(&self.table).entries.values().map(|entry| entry.info.clone()).collect()
    }

    /// Whether any client has a session, one that is still being connected (it is at a question, or at the host key window) as much as
    /// one that is open.
    pub fn has_sessions(&self) -> bool {
        let table=locked(&self.table);
        !table.entries.is_empty() || !table.mcp.is_empty() || !table.deployments.is_empty() || !table.tunnels.is_empty()
    }

    /// The app is quitting: every session ends, its client told why, and no new one starts. Waits up to `wait` for the table to
    /// empty, which is when every client has been told: the app exits when this returns, so a client that was not told by then hears
    /// nothing (its terminal says "The connection to Lunport ended."). The app gives it `QUIT_WAIT`.
    ///
    /// A session that is still being connected is cancelled at once; its client is told, its connection closed, and then the session
    /// leaves the table, on a thread of its own. Nothing waits for what the session's own thread is doing (a question, the host key
    /// window, the engine's connect, which cannot be interrupted): that thread finishes by itself, closes what it connected, and opens
    /// no shell. One that is open, or whose shell is being opened, is ended through the relay, which closes its shell once it has
    /// printed something (or `SETTLE` after it opened) and then tells its client; it leaves the table when its thread is over, which is
    /// after that.
    ///
    /// A shell that is still being opened when the app quits cannot be hurried: `Session::shell` is a blocking engine call as well, and
    /// the shell is closed, and its client told, once the engine is through with it. If that takes longer than `wait` (it may take
    /// longer than `QUIT_WAIT`), `end_all` returns first, the app exits, and the connection of that client ends without a word: its
    /// terminal says "The connection to Lunport ended." instead of why.
    pub fn end_all(self: &Arc<Broker>, wait: Duration) {
        let (connecting, open) = {
            let mut table = locked(&self.table);
            table.quitting = true;
            for cancel in table.mcp.values() {cancel.cancel();}
            for cancel in table.deployments.values() {cancel.cancel();}
            for cancel in table.tunnels.values() {cancel.cancel();}
            let (mut connecting, mut open) = (Vec::new(), Vec::new());
            for entry in table.entries.values_mut() {
                match entry.info.state {
                    SessionState::Connecting if entry.told == Told::No => {
                        entry.told = Told::ByEndAll;
                        connecting.push((entry.info.alias.clone(), entry.conn.clone()));
                    }
                    // The client of a session whose connect has failed is being told why; it is not told the app quit as well.
                    SessionState::Connecting => {}
                    SessionState::Open => open.push((entry.info.alias.clone(), Arc::clone(&entry.conn.control))),
                }
            }
            (connecting, open)
        };
        for (alias, conn) in connecting {
            // Whatever the session waits for gives up at once. Telling the client can block (a client that has stopped reading), so it is
            // done on a thread of its own, which closes the connection when it has (the session's thread leaves that to it, `serve`) and
            // only then takes the session out of the table: not before, or `end_all` would return with the client untold.
            conn.cancel.cancel();
            conn.owner.gone();
            let broker = Arc::clone(self);
            std::thread::spawn(move || {
                say_quit(conn.link.as_ref(), &alias);
                hang_up(&conn.closer);
                broker.told_quit(conn.id);
            });
        }
        for (alias, control) in open {
            std::thread::spawn(move || control.end(&quit_reason(&alias)));
        }
        let deadline = Instant::now() + wait;
        let mut table = locked(&self.table);
        while !table.entries.is_empty() || !table.mcp.is_empty() || !table.deployments.is_empty() || !table.tunnels.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            table = self.changed.wait_timeout(table, left).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Serves one client connection until it ends (the thread the IPC server gives it).
    pub fn serve(self: &Arc<Broker>, stream: Stream, pid: Option<u32>) {
        self.serve_client(stream, pid, None);
    }

    /// The native public endpoint accepts the installed human CLI and a foreground-launch notification.
    pub(crate) fn serve_human_cli(self: &Arc<Broker>, stream: Stream, pid: u32, activate: &dyn Fn()) {
        self.serve_client(stream, Some(pid), Some(activate));
    }

    fn serve_client(self: &Arc<Broker>, stream: Stream, pid: Option<u32>, activate: Option<&dyn Fn()>) {
        let Ok(writer) = stream.try_clone() else { return };
        let link = Arc::new(FrameLink::new(writer));
        let mut reader = stream;
        let refuse = |kind: &str, text: &str| {
            let _ = tell(link.as_ref(), ServerMessage::Event(Event::Error { kind: kind.to_string(), text: text.to_string() }));
        };
        // `hello`, then `open_shell`, each within a short time (a connection is one of 64 and costs a thread); from then on no read timeout
        // (an idle shell is not a dead client).
        let _ = set_read_timeout(&reader, Some(self.hello_wait));
        let first = first_frame(&mut reader);
        if let (Some(activate), First::Control(frame)) = (activate, &first) {
            if frame.as_slice() == crate::desktop_core::human_cli::ACTIVATE_FRAME {
                activate();
                let _ = std::io::Write::write_all(&mut reader, crate::desktop_core::human_cli::ACTIVATED);
                return;
            }
        }
        match greet(first, link.as_ref()) {
            Greeting::Connect => {},
            Greeting::Mcp(info) => return self.serve_mcp(reader, link, pid, info),
            Greeting::Refused => return,
        }
        // The time is for each message: `open_shell` has all of it again. (A socket's read timeout is per read already; a
        // pipe's bound is one deadline, which this sets again.)
        let _ = set_read_timeout(&reader, Some(self.hello_wait));
        let requested_by = requester_of(pid);
        let (host, pty, report_link) = match first_frame(&mut reader) {
            First::Silent => return,
            First::Control(payload) => match decode::<ClientMessage>(&payload) {
                Ok(ClientMessage::OpenShell { host, pty, report_link }) => (host, Some(pty), report_link),
                Ok(ClientMessage::OpenTmux { host, report_link }) if activate.is_none() => (host, None, report_link),
                Ok(ClientMessage::Exec {}) => return refuse(kinds::UNSUPPORTED, "Running a command through Lunport's sessions is not supported yet."),
                Ok(_) | Err(_) => return refuse(kinds::PROTOCOL, "Lunport expected open_shell."),
            },
            First::Data | First::Broken => return refuse(kinds::PROTOCOL, "Lunport expected open_shell."),
        };
        let _ = set_read_timeout(&reader, None);
        let owner = Arc::new(ConnectionOwner::new(Arc::clone(&link)));
        let (control, mut selection, request) = match pty {
            Some(pty) => {
                let control = ShellControl::new();
                control.resize(pty.cols, pty.rows);
                let pty = Pty { term: pty.term, cols: pty.cols, rows: pty.rows };
                (control, None, TerminalRequest::Shell(pty))
            }
            None => {
                let (sender, receiver) = mpsc::sync_channel(1);
                (ShellControl::for_tmux(), Some(sender), TerminalRequest::Tmux(receiver))
            }
        };
        let control = Arc::new(if report_link { control.reporting(Pace::default()) } else { control });
        let cancel = CancelToken::default();
        let Ok(closer) = reader.try_clone() else { return };
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let conn = Conn { id, link: Arc::clone(&link), closer: Arc::new(closer), owner: Arc::clone(&owner), control: Arc::clone(&control), cancel: cancel.clone(), requester_id:crate::mcp::RequestContext::from_peer(pid,None).requester_id };
        // From here on the session is in the table, whatever it is doing, so that the app sees it and can end it.
        if !self.enter(&conn, &host, requested_by) {
            return say_quit(link.as_ref(), &host.to_string());
        }
        let worker = {
            let (broker, conn) = (Arc::clone(self), conn.clone());
            std::thread::Builder::new().name(crate::identity::thread_name("session")).spawn(move || {
                let _over = SessionOver { broker: &broker, conn: &conn };
                broker.run_session(&conn, &host, request);
            })
        };
        let Ok(worker) = worker else {
            return self.could_not_start(&conn);
        };
        // The client's messages, until it closes or goes away.
        loop {
            match read_frame(&mut reader) {
                Ok(Some(Frame::Data(bytes))) => control.input(&bytes, link.as_ref()),
                Ok(Some(Frame::Control(payload))) => match decode::<ClientMessage>(&payload) {
                    Ok(ClientMessage::WindowChange { cols, rows }) => control.resize(cols, rows),
                    Ok(ClientMessage::Answer { question_id, value, cancel: cancelled }) => owner.answer(&question_id, value.map(Zeroizing::new), cancelled),
                    Ok(ClientMessage::TmuxSelect { target }) if selection.is_some() => {
                        if let Some(sender) = selection.take() {
                            let _ = sender.try_send(target);
                        }
                    }
                    Ok(ClientMessage::Close) => break,
                    Ok(_) | Err(_) => refuse(kinds::PROTOCOL, "Lunport did not expect that message."),
                },
                Ok(None) | Err(_) => break,
            }
        }
        // The owner is gone: whatever waits for it gives up, and the shell (once it has printed something) and the session are closed.
        cancel.cancel();
        drop(selection);
        owner.gone();
        control.owner_gone();
        let _ = worker.join();
    }

    fn serve_mcp(self:&Arc<Self>, mut reader:Stream, link:Arc<FrameLink>, pid:Option<u32>, info:Option<serde_json::Value>) {
        use super::protocol::{McpClientMessage, McpServerMessage};
        let response=|result:Result<serde_json::Value,String>|{
            let (result,error)=match result {Ok(v)=>(Some(v),None),Err(e)=>(None,Some(e))};
            let _=write_control(&mut locked(&link.writer).stream,&McpServerMessage::McpResult{result,error});
        };
        let Some(handler)=locked(&self.mcp).clone() else {response(Err("MCP is unavailable in this broker.".into()));return;};
        let (method,params)=match first_frame(&mut reader) {First::Control(p)=>match decode::<McpClientMessage>(&p){Ok(McpClientMessage::McpCall{method,params})=>(method,params),_=>return},_=>return};
        let cancel=CancelToken::default(); let id=self.next_id.fetch_add(1,Ordering::SeqCst)+1;
        { let mut table=locked(&self.table);if table.quitting||table.mcp.len()>=16{drop(table);response(Err("MCP broker is busy or quitting.".into()));return;}table.mcp.insert(id,cancel.clone()); }
        let _=set_read_timeout(&reader,None);
        let Ok(closer)=reader.try_clone() else {locked(&self.table).mcp.remove(&id);self.changed.notify_all();return;};
        let broker=self.clone(); let worker_cancel=cancel.clone();
        let worker=std::thread::Builder::new().name(crate::identity::thread_name("mcp-session")).spawn(move||{
            struct Leaving<'a>{broker:&'a Broker,id:u64,closer:Stream}
            impl Drop for Leaving<'_>{fn drop(&mut self){hang_up(&self.closer);locked(&self.broker.table).mcp.remove(&self.id);self.broker.changed.notify_all();}}
            let _leave=Leaving{broker:&broker,id,closer};
            let connector=broker.connector();
            let mut context=crate::mcp::RequestContext::from_peer(pid,info.as_ref());context.id=format!("mcp-session-{id}");
            let output=handler(&connector,&method,&params,context,&worker_cancel);
            let (result,error)=match output{Ok(v)=>(Some(v),None),Err(e)=>(None,Some(e))};
            let _=write_control(&mut locked(&link.writer).stream,&McpServerMessage::McpResult{result,error});
        });
        if let Ok(worker)=worker {
            // Only Close is accepted. Answers, PID and authentication material never come from an MCP client.
            let _=read_frame(&mut reader);cancel.cancel();let _=worker.join();
        } else {cancel.cancel();locked(&self.table).mcp.remove(&id);self.changed.notify_all();}
    }

    /// The thread for the session could not be started: its client is told so, and then the session leaves the table and its connection
    /// is closed (`forget`). Unless `end_all` marked the entry in the meantime: it tells the client that the app is quitting, closes the
    /// connection and takes the entry out, and the client is not told both.
    fn could_not_start(&self, conn: &Conn) {
        if self.claim(conn.id) {
            could_not_open(conn.link.as_ref(), kinds::CONNECT, "Lunport could not start the session.");
        }
        self.forget(conn.id);
    }

    /// Puts the session in the table, still connecting; `false` when the app is quitting (`end_all` has started), and none is started.
    fn enter(&self, conn: &Conn, query: &HostQuery, requested_by: Option<Vec<String>>) -> bool {
        let started_at_ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_millis() as u64).unwrap_or(0);
        let host_id = match query {
            HostQuery::Id(id) => Some(HostId::from(id.as_str())),
            HostQuery::Alias(_) => None,
        };
        let info = SessionInfo { id: conn.id, alias: query.to_string(), host_id, state: SessionState::Connecting, requested_by, started_at_ms };
        let mut table = locked(&self.table);
        if table.quitting {
            return false;
        }
        table.entries.insert(conn.id, Entry { info, told: Told::No, conn: conn.clone() });
        true
    }

    /// The session's thread is over (or was never started: `could_not_start`): the session leaves the table. Says whom the client of a
    /// session that was still being connected has been told by. The entry of a client `end_all` is telling stays, however the thread
    /// ended: the telling thread takes it out when it has told the client (`told_quit`), because `end_all` must not return before. When
    /// the entry is this thread's to take out, its connection is closed first (one `shutdown`, under the table's lock): `end_all` returns
    /// as soon as the table is empty, and every client it ended must be able to read the end of its stream by then.
    fn forget(&self, id: u64) -> Told {
        let mut table = locked(&self.table);
        let told = table.entries.get(&id).map_or(Told::No, |entry| entry.told);
        if told != Told::ByEndAll {
            if let Some(entry) = table.entries.remove(&id) {
                hang_up(&entry.conn.closer);
            }
        }
        drop(table);
        self.changed.notify_all();
        told
    }

    /// `end_all` has told the client of a session that was still being connected that the app quit, and has closed its connection: the
    /// session leaves the table, which lets `end_all` return.
    fn told_quit(&self, id: u64) {
        locked(&self.table).entries.remove(&id);
        self.changed.notify_all();
    }

    /// Whether the caller may tell the client of a session that is still connecting how its connect ended; `false` when `end_all` has
    /// told it already.
    fn claim(&self, id: u64) -> bool {
        match locked(&self.table).entries.get_mut(&id) {
            Some(entry) if entry.told != Told::No => false,
            Some(entry) => {
                entry.told = Told::BySession;
                true
            }
            // The session's thread takes its entry out itself, when it is over, which is after it has claimed. Only `end_all`, once it
            // has told the client, takes one out from under a thread that is still running.
            None => false,
        }
    }

    /// The connect has made a session to `destination`: the session becomes an open one. `false` when `end_all` has told its client the
    /// app is quitting while the connect was going on: the session is then closed, not given a shell.
    fn promote(&self, id: u64, destination: &Hop) -> bool {
        let mut table = locked(&self.table);
        let Some(entry) = table.entries.get_mut(&id) else { return false };
        if entry.told != Told::No {
            return false;
        }
        entry.info.state = SessionState::Open;
        entry.info.alias = destination.alias.clone();
        entry.info.host_id = Some(destination.id.clone());
        true
    }

    /// The session thread: connects, then runs the shell. A failure is told to the client (unless it is gone) as an error and an exit
    /// without a status.
    fn run_session(&self, conn: &Conn, host: &HostQuery, request: TerminalRequest) {
        let info=locked(&self.table).entries.get(&conn.id).map(|e|e.info.clone());
        let log=ConnectLog{callback:locked(&self.audit).clone(),entry:Mutex::new(crate::mcp::McpAuditEntry{
            id:format!("connect-{}",conn.id),client:"connect".into(),alias:host.to_string(),host_id:info.as_ref().and_then(|i|i.host_id.as_ref().map(|h|h.as_str().into())),requested_by:info.and_then(|i|i.requested_by).unwrap_or_else(||vec!["Unknown".into()]),requester_id:conn.requester_id.clone(),outcome:"error".into(),..Default::default()
        })};
        let connector = self.connector();
        let factory = locked(&self.authentication_owner).clone();
        let owner = SessionOwner {
            terminal: conn.owner.as_ref(),
            authentication: factory.map(|factory| factory(conn.id, conn.cancel.clone())),
        };
        let failed = |failure: ConnectFailure| {
            if failure.kind==CANCELLED || conn.cancel.is_cancelled(){let mut entry=locked(&log.entry);entry.outcome="canceled".into();entry.ended=Some("canceled".into());}
            // Cancelling a native question leaves the terminal connected: it still needs an exit.
            if (failure.kind != CANCELLED || !conn.cancel.is_cancelled()) && !conn.control.is_gone() && self.claim(conn.id) {
                let failure = conn.owner.failure_told(failure);
                could_not_open(conn.link.as_ref(), &failure.kind, &failure.text);
            }
        };
        // Asked after the host is found and before anything connects. A host that cannot be read for the question is not connected
        // to: the connect reads it again, and what nobody was asked about must not open because that second reading worked.
        if let Some(admission) = locked(&self.admission).clone() {
            let target = match self.directory.resolve_public(host) {
                Ok(target) => target,
                Err(error) => return failed(super::connect::directory_failure(error)),
            };
            let waiting = || conn.owner.host_key_notice(ADMISSION_WAITING);
            let answer = admission.admit(&target, &waiting, &conn.cancel);
            // What was allowed is the host as it was shown: one that leads elsewhere by the time of the answer is not it.
            let changed = answer == Admitted::Yes && self.directory.resolve_public(host).ok().map(|now| route_of(&now)) != Some(route_of(&target));
            if answer != Admitted::Yes || changed {
                // A client that went away and an app that quits withdraw the question: neither is a refusal, and the client was
                // told, or is gone.
                let withdrawn = conn.cancel.is_cancelled();
                {
                    let mut entry = locked(&log.entry);
                    entry.outcome = if withdrawn { "canceled" } else { "denied" }.into();
                    if withdrawn {
                        entry.ended = Some("canceled".into());
                    }
                }
                if !withdrawn && !conn.control.is_gone() && self.claim(conn.id) {
                    let text = match answer {
                        Admitted::Yes => ADMISSION_CHANGED,
                        Admitted::Refused => ADMISSION_REFUSED,
                        Admitted::Unanswered => ADMISSION_UNANSWERED,
                    };
                    could_not_open(conn.link.as_ref(), kinds::REFUSED, text);
                }
                return;
            }
        }
        let connected = match connector.connect(host, &owner, &conn.cancel) {
            Ok(connected) => connected,
            Err(failure) => return failed(failure),
        };
        let Some(destination) = connected.target.hops.last() else { return };
        {let mut entry=locked(&log.entry);entry.alias=destination.alias.clone();entry.host_id=Some(destination.id.as_str().into());entry.outcome="allowed".into();}
        let link = AuditLink { inner: conn.link.as_ref(), log: &log };
        let request = match request {
            TerminalRequest::Shell(pty) => ChannelRequest::Shell(pty),
            TerminalRequest::Tmux(selection) => {
                match super::tmux::select(connected.session.as_ref(), &link, &conn.cancel, selection) {
                    Ok(Some(command)) => ChannelRequest::Tmux(command),
                    outcome => {
                        if conn.cancel.is_cancelled() {
                            let mut entry = locked(&log.entry);
                            entry.outcome = "canceled".into();
                            entry.ended = Some("canceled".into());
                        } else if let Err(text) = outcome {
                            if self.claim(conn.id) {
                                let kind = if connected.session.is_alive() { kinds::TMUX } else { kinds::CONNECT };
                                could_not_open(&link, kind, &text);
                            }
                        }
                        connected.session.close();
                        return;
                    }
                }
            }
        };
        if conn.cancel.is_cancelled() || !self.promote(conn.id, destination) {
            connected.session.close();
            return;
        }
        run_terminal(connected, request, &link, &conn.control, &conn.id.to_string());
        if conn.cancel.is_cancelled(){let mut e=locked(&log.entry);if e.exit_code.is_none() && e.signal.is_none(){e.outcome="canceled".into();e.ended=Some("canceled".into());}}
    }
}

/// Native questions keep trusted hop context and cancellation; public notices still reach the terminal.
struct SessionOwner<'a> {
    terminal: &'a dyn Owner,
    authentication: Option<Arc<dyn Owner>>,
}
/// What the terminal is told while a question is answered in the app's window.
fn waiting_line(kind: QuestionKind) -> &'static str {
    match kind {
        QuestionKind::Grant => "Waiting for you to request a Privileged Access Manager grant in Lunport.",
        _ => "Waiting for you to complete SSH authentication in Lunport.",
    }
}
impl Owner for SessionOwner<'_> {
    fn ask(&self, kind: QuestionKind, text: &str, echo: bool, deadline: Option<Instant>) -> Reply {
        match &self.authentication {
            Some(owner) => {
                self.terminal.host_key_notice(waiting_line(kind));
                owner.ask(kind, text, echo, deadline)
            }
            None => self.terminal.ask(kind, text, echo, deadline),
        }
    }
    fn ask_at(&self, hop: &crate::ssh::HopRef, kind: QuestionKind, text: &str, echo: bool, deadline: Option<Instant>) -> Reply {
        match &self.authentication {
            Some(owner) => {
                self.terminal.host_key_notice(waiting_line(kind));
                owner.ask_at(hop, kind, text, echo, deadline)
            }
            None => self.terminal.ask_at(hop, kind, text, echo, deadline),
        }
    }
    fn host_key_notice(&self, text: &str) { self.terminal.host_key_notice(text); }
    fn banner(&self, text: &str) { self.terminal.banner(text); }
}

/// Captures only public terminal status; terminal bytes and authentication never enter the log.
struct ConnectLog {callback:Option<Arc<dyn Fn(crate::mcp::McpAuditEntry)+Send+Sync>>,entry:Mutex<crate::mcp::McpAuditEntry>}
impl Drop for ConnectLog {fn drop(&mut self){if let Some(callback)=&self.callback{let mut entry=locked(&self.entry).clone();entry.at_ms=SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;entry.completed_at_ms=entry.at_ms;callback(entry);}}}
struct AuditLink<'a>{inner:&'a dyn ClientLink,log:&'a ConnectLog}
impl ClientLink for AuditLink<'_>{
    fn send(&self,message:&ServerMessage)->std::io::Result<()>{self.send_all(std::slice::from_ref(message))}
    fn send_all(&self,messages:&[ServerMessage])->std::io::Result<()>{
        for m in messages {match m{
            ServerMessage::Exited{code,signal}=>{let mut e=locked(&self.log.entry);e.exit_code=code.map(i64::from);e.signal=signal.clone();e.ended=Some(if code.is_some(){"exited"}else if signal.is_some(){"signaled"}else{"disconnected"}.into());},
            ServerMessage::Event(Event::Error{..})=>locked(&self.log.entry).outcome="error".into(),_=>{}
        }}self.inner.send_all(messages)
    }
    fn send_data(&self,bytes:&[u8])->std::io::Result<()>{self.inner.send_data(bytes)}
}

/// What becomes of a session whichever way its thread ends, a panic included (the thread unwinds through this): it leaves the table, its
/// connection closed first (`forget`), which ends the reader of `serve` and tells the client. `end_all` closes the connection of a client
/// it told the app is quitting, after it has told it, so `forget` leaves that one to it.
struct SessionOver<'a> {
    broker: &'a Broker,
    conn: &'a Conn,
}

impl Drop for SessionOver<'_> {
    fn drop(&mut self) {
        self.broker.forget(self.conn.id);
    }
}

/// A session that could not be opened: the error, then `exited` without a status, written as one piece.
fn could_not_open(link: &dyn ClientLink, kind: &str, text: &str) {
    let error = ServerMessage::Event(Event::Error { kind: kind.to_string(), text: text.to_string() });
    let _ = tell_all(link, vec![error, ServerMessage::Exited { code: None, signal: None }]);
}

/// Tells a client that the app quit under its session: the sentence and `exited`, written as one piece. Another thread of the
/// session may be writing to the client at the same moment (a banner, a notice, a question), and none of it may come between them.
fn say_quit(link: &dyn ClientLink, alias: &str) {
    let _ = tell_all(link, vec![ServerMessage::Event(Event::Disconnected { reason: quit_reason(alias) }), ServerMessage::Exited { code: None, signal: None }]);
}

/// What a connection said when the broker looked for one of its first two messages.
enum First {
    Control(Zeroizing<Vec<u8>>),
    /// Keystrokes.
    Data,
    /// A frame that cannot be read, so the stream is out of step: the client can still be told so.
    Broken,
    /// The client closed the connection, or nothing could be read from it (it said nothing for too long): nobody is there to be told.
    Silent,
}

fn first_frame(reader: &mut Stream) -> First {
    match read_frame(reader) {
        Ok(Some(Frame::Control(payload))) => First::Control(payload),
        Ok(Some(Frame::Data(_))) => First::Data,
        Ok(None) | Err(FrameError::Io(_)) => First::Silent,
        Err(_) => First::Broken,
    }
}

/// The protocol version a `hello` names, whatever else it says.
fn hello_version(payload: &[u8]) -> Option<u64> {
    let message: serde_json::Value = serde_json::from_slice(payload).ok()?;
    if message.get("type")?.as_str()? != "hello" {
        return None;
    }
    message.get("version")?.as_u64()
}

/// Reads the first message of a connection, which has to be the `hello` of `lunport connect` in this protocol version. Anything else is
/// refused by name with an `error` event, and `false` comes back: the connection is closed, and nothing was started. The
/// version is looked at first: a client of another version may say hello in ways this version cannot read, and what helps its user then
/// is to be told to quit Lunport and open it again, whoever the client says it is.
enum Greeting {Connect,Mcp(Option<serde_json::Value>),Refused}
fn greet(first: First, link: &dyn ClientLink) -> Greeting {
    let refuse = |kind: &str, text: String| {
        let _ = tell(link, ServerMessage::Event(Event::Error { kind: kind.to_string(), text }));
        Greeting::Refused
    };
    match first {
        First::Silent => Greeting::Refused,
        First::Broken => refuse(kinds::PROTOCOL, "Lunport could not read the first message.".to_string()),
        First::Data => refuse(kinds::PROTOCOL, "The first message must be hello.".to_string()),
        First::Control(payload) => {
            if let Ok(ClientMessage::Hello {client:ClientKind::Mcp,version:super::protocol::MCP_PROTOCOL_VERSION,client_info})=decode::<ClientMessage>(&payload) {return Greeting::Mcp(client_info);}
            if let Some(version) = hello_version(&payload).filter(|version| *version != u64::from(PROTOCOL_VERSION)) {
                let text = format!("This lunport speaks protocol {version} and the Lunport that is running speaks {PROTOCOL_VERSION}. Quit Lunport and open it again.");
                return refuse(kinds::PROTOCOL, text);
            }
            match decode::<ClientMessage>(&payload) {
                Ok(ClientMessage::Hello { client: ClientKind::Connect, version: PROTOCOL_VERSION, .. }) => Greeting::Connect,
                Ok(ClientMessage::Hello { client: ClientKind::Mcp, .. }) => refuse(kinds::UNSUPPORTED, "The MCP adapter cannot use Lunport's sessions yet.".to_string()),
                Ok(ClientMessage::Hello { .. }) | Err(_) => refuse(kinds::PROTOCOL, "Lunport could not read the first message.".to_string()),
                Ok(_) => refuse(kinds::PROTOCOL, "The first message must be hello.".to_string()),
            }
        }
    }
}

#[cfg(unix)]
fn set_read_timeout(stream: &Stream, timeout: Option<Duration>) -> std::io::Result<()> {
    stream.set_read_timeout(timeout)
}

/// A Windows pipe has no read timeout: the connection is hung up instead when the time is over without the bound being cleared
/// (`PipeStream::hang_up_after`), and what waits on it reads the end of the stream.
#[cfg(windows)]
fn set_read_timeout(stream: &Stream, timeout: Option<Duration>) -> std::io::Result<()> {
    stream.hang_up_after(timeout)
}

/// Closes the connection both ways: the client reads its end, and a read blocked on it returns.
#[cfg(unix)]
fn hang_up(stream: &Stream) {
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// A pipe has no `shutdown`: the connection is hung up for good, so that a read or a write blocked on it returns and every
/// one after it fails. The client reads what was written before, and the end of the pipe once the broker's last handle on it is closed.
#[cfg(windows)]
fn hang_up(stream: &Stream) {
    stream.hang_up();
}

/// The client's connection, as the relay writes to it: whole frames under one lock. `exited` is the last thing a client is told: once it
/// has been written, nothing else is. A thread that did not know the session was over, because it passed its check just before the
/// session ended, would otherwise put a question or a banner after it.
struct FrameLink {
    writer: Mutex<Writer>,
}

struct Writer {
    stream: Stream,
    /// `exited` has been written.
    finished: bool,
}

impl FrameLink {
    fn new(stream: Stream) -> FrameLink {
        FrameLink { writer: Mutex::new(Writer { stream, finished: false }) }
    }
}

/// Why nothing is written to a client any more once it has been told the session is over.
fn after_exited() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "the client has been told that the session is over")
}

impl ClientLink for FrameLink {
    fn send(&self, message: &ServerMessage) -> std::io::Result<()> {
        self.send_all(std::slice::from_ref(message))
    }

    /// All the messages under one hold of the writer. A message too large for a frame is not written at all and leaves the stream in
    /// step, so the ones after it are written still (`exited` must reach the client); the caller is told. Any other error means the
    /// client is gone.
    fn send_all(&self, messages: &[ServerMessage]) -> std::io::Result<()> {
        let mut writer = locked(&self.writer);
        let mut unwritten = Ok(());
        for message in messages {
            // Looked at for every message: one that follows `exited` in the same sequence is not written either.
            if writer.finished {
                return Err(after_exited());
            }
            match write_control(&mut writer.stream, message) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                    if unwritten.is_ok() {
                        unwritten = Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
            if matches!(message, ServerMessage::Exited { .. }) {
                writer.finished = true;
            }
        }
        unwritten
    }

    fn send_data(&self, bytes: &[u8]) -> std::io::Result<()> {
        let mut writer = locked(&self.writer);
        if writer.finished {
            return Err(after_exited());
        }
        write_data(&mut writer.stream, bytes)
    }
}

/// The questions an owner has asked.
#[derive(Default)]
struct Questions {
    /// The client is gone (`ConnectionOwner::gone`): a question asked from now on is `Gone` at once.
    gone: bool,
    /// The questions waiting for an answer, by id. Emptied when the client is gone, which wakes every waiting `ask` with `Gone`.
    waiting: HashMap<String, SyncSender<Reply>>,
}

/// The owner of a session: its client. A question goes out as a `question` frame; the connection's reader delivers the answer.
struct ConnectionOwner {
    link: Arc<FrameLink>,
    questions: Mutex<Questions>,
    next_question: AtomicU64,
    /// A question was too large to send (`ask`), although the client is there: see `failure_told`.
    unshown: AtomicBool,
}

/// The end of the sentence about a login that ended because the owner gave no answer to a keyboard-interactive prompt, as the engine
/// writes it, and as it reads when the question could not be shown to the owner.
const PROMPT_CANCELLED: &str = "(the prompt was cancelled).";
const PROMPT_NOT_SHOWN: &str = "(the prompt could not be shown).";

impl ConnectionOwner {
    fn new(link: Arc<FrameLink>) -> ConnectionOwner {
        ConnectionOwner { link, questions: Mutex::new(Questions::default()), next_question: AtomicU64::new(0), unshown: AtomicBool::new(false) }
    }

    /// `failure` as the client is told it. A prompt too large for a frame (a server can write one) is not shown, which `ask` answers as
    /// `Gone`, like a client that has left, and the engine, which is told only that nobody answered, calls the prompt cancelled. Nobody
    /// cancelled it: the sentence says it could not be shown.
    fn failure_told(&self, failure: ConnectFailure) -> ConnectFailure {
        if self.unshown.load(Ordering::SeqCst) && failure.kind == kinds::AUTH {
            if let Some(sentence) = failure.text.strip_suffix(PROMPT_CANCELLED) {
                return ConnectFailure { text: format!("{sentence}{PROMPT_NOT_SHOWN}"), ..failure };
            }
        }
        failure
    }

    fn question_id(&self) -> String {
        format!("q{}", self.next_question.fetch_add(1, Ordering::SeqCst) + 1)
    }

    /// The client's answer to `question_id` (a late or unknown one is dropped). The value can be a password: it arrives in a `Zeroizing`,
    /// moved there where it was read, so that no way out of here, an early one included, leaves a plain copy of it behind.
    fn answer(&self, question_id: &str, value: Option<Zeroizing<String>>, cancelled: bool) {
        let Some(waiting) = locked(&self.questions).waiting.remove(question_id) else { return };
        let reply = match value {
            Some(value) if !cancelled => Reply::Answer(value),
            _ => Reply::Cancelled,
        };
        let _ = waiting.try_send(reply);
    }

    /// The client is gone: whatever waits for an answer is given up on, and nothing is asked any more.
    fn gone(&self) {
        let mut questions = locked(&self.questions);
        questions.gone = true;
        questions.waiting.clear();
    }

    fn is_gone(&self) -> bool {
        locked(&self.questions).gone
    }
}

impl Owner for ConnectionOwner {
    fn ask(&self, kind: QuestionKind, text: &str, echo: bool, deadline: Option<Instant>) -> Reply {
        let question_id = self.question_id();
        let (answer, answered) = mpsc::sync_channel(1);
        {
            // Checked and inserted under one lock: a question cannot be added after `gone` has emptied the table, and wait out its deadline.
            let mut questions = locked(&self.questions);
            if questions.gone {
                return Reply::Gone;
            }
            questions.waiting.insert(question_id.clone(), answer);
        }
        let deadline_ms = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()).as_millis() as u64);
        let question = Question { question_id: question_id.clone(), kind, text: text.to_string(), echo, deadline_ms };
        if let Err(error) = tell(self.link.as_ref(), ServerMessage::Question(question)) {
            locked(&self.questions).waiting.remove(&question_id);
            // A question that does not fit in a frame is not written at all (the stream is good, and the client may be there); any
            // other failure means the client is gone.
            if error.kind() == std::io::ErrorKind::InvalidInput {
                self.unshown.store(true, Ordering::SeqCst);
            }
            return Reply::Gone;
        }
        let reply = match deadline {
            None => answered.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(deadline) => answered.recv_timeout(deadline.saturating_duration_since(Instant::now())),
        };
        match reply {
            Ok(reply) => reply,
            Err(RecvTimeoutError::Timeout) => {
                locked(&self.questions).waiting.remove(&question_id);
                Reply::TimedOut
            }
            Err(RecvTimeoutError::Disconnected) => Reply::Gone,
        }
    }

    /// Nothing is shown to a client that is gone, or is being told the session is over: it would come after the sentence that ends it, or
    /// in the middle of it.
    fn host_key_notice(&self, text: &str) {
        if self.is_gone() {
            return;
        }
        let question = Question { question_id: self.question_id(), kind: QuestionKind::HostKeyNotice, text: text.to_string(), echo: false, deadline_ms: None };
        let _ = tell(self.link.as_ref(), ServerMessage::Question(question));
    }

    fn banner(&self, text: &str) {
        if self.is_gone() {
            return;
        }
        let _ = tell(self.link.as_ref(), ServerMessage::Event(Event::Banner { text: text.to_string() }));
    }
}

/// The process chain without Lunport's own executable: `lunport connect` is Lunport, and the person's program is what started it.
pub fn without_own_executable(chain: Vec<ProcInfo>, own: Option<&Path>) -> Vec<ProcInfo> {
    let Some(own) = own else { return chain };
    chain.into_iter().filter(|process| process.path.as_deref().map(Path::new) != Some(own)).collect()
}

/// Who connected: the peer's process chain, without Lunport's own executable, named as `ipc::peer` names programs.
pub fn requester_of(pid: Option<u32>) -> Option<Vec<String>> {
    let own = std::env::current_exe().ok().map(|path| std::fs::canonicalize(&path).unwrap_or(path));
    let chain = without_own_executable(peer::process_chain(pid?), own.as_deref());
    peer::identify(&chain).map(|program| program.chain)
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    use super::*;
    use crate::session::protocol::{read_frame, write_control, write_data, write_frame, Frame, PtyRequest, QuestionKind, CONTROL, DATA, MAX_FRAME};
    use crate::session::directory::{DirectoryError, PinnedKey};
    use crate::session::testing::{locked, Decision, FakeConfirmer, FakeDirectory, FakeKeys, GatedEngine, WaitingConfirmer};
    use crate::ssh::fake::{default_server_key, FakeEngine, FakeEvent, FakeLogin, FakeMethods, FakeShell};
    use crate::ipc::peer::ProcInfo;
    use crate::ssh::{AuthMethod, AuthSource, ConnectError, DisconnectKind, DisconnectReason, Exit, HostKey, HostKeyPolicy, Session, SessionError};
    use crate::sync::testkit::MemKeychain;

    /// What the client received.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Got {
        Message(ServerMessage),
        Data(Vec<u8>),
    }

    /// A client of the broker, speaking the protocol over a socket.
    struct Client {
        stream: UnixStream,
    }

    impl Client {
        fn connect(sock: &Path) -> Client {
            let stream = UnixStream::connect(sock).expect("the broker listens");
            stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            Client { stream }
        }

        fn send(&mut self, message: &ClientMessage) {
            write_control(&mut self.stream, message).expect("the broker reads");
        }

        fn hello(&mut self) {
            self.send(&ClientMessage::Hello { client: ClientKind::Connect, version: PROTOCOL_VERSION, client_info: None });
        }

        fn open(&mut self, alias: &str) {
            self.hello();
            self.send(&ClientMessage::OpenShell { host: HostQuery::Alias(alias.into()), pty: PtyRequest { cols: 80, rows: 24, term: "xterm-256color".into() }, report_link: false });
        }

        fn type_text(&mut self, text: &str) {
            write_data(&mut self.stream, text.as_bytes()).unwrap();
        }

        /// The next thing the broker sent; `None` once it has closed the connection.
        fn next(&mut self) -> Option<Got> {
            match read_frame(&mut self.stream).expect("a frame or the end") {
                None => None,
                Some(Frame::Control(payload)) => Some(Got::Message(decode::<ServerMessage>(&payload).expect("a server message"))),
                Some(Frame::Data(bytes)) => Some(Got::Data(bytes.to_vec())),
            }
        }

        fn next_message(&mut self) -> ServerMessage {
            loop {
                match self.next() {
                    Some(Got::Message(message)) => return message,
                    Some(Got::Data(_)) => continue,
                    None => panic!("the broker closed the connection"),
                }
            }
        }

        /// Everything until the broker closes the connection: the output, and the messages.
        fn rest(&mut self) -> (Vec<u8>, Vec<ServerMessage>) {
            let (mut output, mut messages) = (Vec::new(), Vec::new());
            while let Some(got) = self.next() {
                match got {
                    Got::Data(bytes) => output.extend(bytes),
                    Got::Message(message) => messages.push(message),
                }
            }
            (output, messages)
        }

        fn answer(&mut self, question_id: &str, value: Option<&str>) {
            self.send(&ClientMessage::Answer { question_id: question_id.into(), value: value.map(str::to_string), cancel: value.is_none() });
        }

        /// What the broker has written that can be read now, without waiting for more, and whether it has closed the connection by now.
        fn ready_now(&mut self) -> (Vec<Got>, bool) {
            self.stream.set_nonblocking(true).unwrap();
            let mut got = Vec::new();
            let closed = loop {
                match read_frame(&mut self.stream) {
                    Ok(Some(Frame::Control(payload))) => got.push(Got::Message(decode::<ServerMessage>(&payload).expect("a server message"))),
                    Ok(Some(Frame::Data(bytes))) => got.push(Got::Data(bytes.to_vec())),
                    Ok(None) => break true,
                    Err(FrameError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => break false,
                    Err(error) => panic!("a frame, the end of the stream, or nothing yet: {error}"),
                }
            };
            self.stream.set_nonblocking(false).unwrap();
            (got, closed)
        }
    }

    struct World {
        broker: Arc<Broker>,
        engine: Arc<FakeEngine>,
        /// The gates of the engine's connects and shell opens: open, unless the test closed one when it made the world.
        gates: Arc<GatedEngine>,
        directory: Arc<FakeDirectory>,
        sock: std::path::PathBuf,
        _dir: tempfile::TempDir,
    }

    /// A broker over `engine`, `directory` and `confirmer`, listening on a socket in a short temp directory (macOS limits socket paths).
    fn world_with(engine: FakeEngine, directory: FakeDirectory, confirmer: Arc<dyn HostKeyConfirmer>, keychain: MemKeychain) -> World {
        world_gated(engine, directory, confirmer, keychain, |gated| gated)
    }

    /// Like `world_with`, with the gates of the engine made by `gate` (`GatedEngine::holding_connects`, `holding_shells`).
    fn world_gated(engine: FakeEngine, directory: FakeDirectory, confirmer: Arc<dyn HostKeyConfirmer>, keychain: MemKeychain, gate: impl FnOnce(GatedEngine) -> GatedEngine) -> World {
        world_reading(engine, directory, confirmer, keychain, gate, |directory| directory)
    }

    /// Like `world_gated`, with a broker that reads the hosts through what `reading` makes of the directory.
    fn world_reading(
        engine: FakeEngine,
        directory: FakeDirectory,
        confirmer: Arc<dyn HostKeyConfirmer>,
        keychain: MemKeychain,
        gate: impl FnOnce(GatedEngine) -> GatedEngine,
        reading: impl FnOnce(Arc<FakeDirectory>) -> Arc<dyn HostDirectory>,
    ) -> World {
        let (engine, directory) = (Arc::new(engine), Arc::new(directory));
        let gates = Arc::new(gate(GatedEngine::new(Arc::clone(&engine))));
        let broker = Broker::new(
            Arc::clone(&gates) as Arc<dyn SshEngine>,
            reading(Arc::clone(&directory)),
            Arc::new(FakeKeys::new()),
            Arc::new(keychain),
            confirmer,
        );
        let dir = tempfile::Builder::new().prefix("sb").tempdir_in("/tmp").unwrap();
        let ipc = dir.path().join("ipc");
        assert_eq!(crate::ipc::server::listen_unix(&ipc, broker.handler()).unwrap(), crate::ipc::server::Started::Running);
        World { broker, engine, gates, directory, sock: ipc.join("sock"), _dir: dir }
    }

    /// Like `world`, with a broker that gives a new connection `hello_wait` for each of `hello` and `open_shell`.
    fn world_waiting(hello_wait: Duration) -> World {
        let (engine, directory) = (Arc::new(FakeEngine::new()), Arc::new(pinned_web()));
        let gates = Arc::new(GatedEngine::new(Arc::clone(&engine)));
        let broker = Broker::with_hello_wait(
            Arc::clone(&gates) as Arc<dyn SshEngine>,
            Arc::clone(&directory) as Arc<dyn HostDirectory>,
            Arc::new(FakeKeys::new()),
            Arc::new(saved_password()),
            Arc::new(FakeConfirmer::default()),
            hello_wait,
        );
        let dir = tempfile::Builder::new().prefix("sb").tempdir_in("/tmp").unwrap();
        let ipc = dir.path().join("ipc");
        assert_eq!(crate::ipc::server::listen_unix(&ipc, broker.handler()).unwrap(), crate::ipc::server::Started::Running);
        World { broker, engine, gates, directory, sock: ipc.join("sock"), _dir: dir }
    }

    /// `web` is pinned and its password is saved: it connects without a question.
    fn world(engine: FakeEngine) -> World {
        world_gated(engine, pinned_web(), Arc::new(FakeConfirmer::default()), saved_password(), |gated| gated)
    }

    #[test]
    fn tunnels_keep_the_app_alive_and_quit_waits_until_listener_cleanup() {
        let world = world(FakeEngine::new());
        let cancel = CancelToken::default();
        let registration = world.broker.register_tunnel(cancel.clone()).unwrap();
        assert!(world.broker.has_sessions());
        let broker = Arc::clone(&world.broker);
        let ending = std::thread::spawn(move || broker.end_all(Duration::from_secs(5)));
        crate::ssh::testing::eventually("the tunnel to be cancelled", 2, || cancel.is_cancelled());
        assert!(!ending.is_finished());
        assert!(world.broker.has_sessions());
        drop(registration);
        ending.join().unwrap();
        assert!(!world.broker.has_sessions());
        assert!(world.broker.register_tunnel(CancelToken::default()).is_err());
    }

    /// An admission that answers as it was made to and keeps the hops of what it was asked about. One that asks says so first; one
    /// that holds waits until the session is cancelled.
    struct FakeAdmission {
        answer: Admitted,
        asks: bool,
        holds: bool,
        asked: Mutex<Vec<Vec<String>>>,
    }

    impl FakeAdmission {
        fn answering(answer: Admitted, asks: bool) -> Arc<FakeAdmission> {
            Arc::new(FakeAdmission { answer, asks, holds: false, asked: Mutex::new(Vec::new()) })
        }
        fn asked(&self) -> Vec<Vec<String>> {
            locked(&self.asked).clone()
        }
    }

    impl Admission for FakeAdmission {
        fn admit(&self, target: &Target, waiting: &dyn Fn(), cancel: &CancelToken) -> Admitted {
            locked(&self.asked).push(target.hops.iter().map(|hop| hop.alias.clone()).collect());
            if self.asks {
                waiting();
            }
            while self.holds && !cancel.is_cancelled() {
                std::thread::sleep(Duration::from_millis(10));
            }
            self.answer
        }
    }

    fn waiting_notice() -> ServerMessage {
        ServerMessage::Question(Question { question_id: "q1".into(), kind: QuestionKind::HostKeyNotice, text: ADMISSION_WAITING.into(), echo: false, deadline_ms: None })
    }

    fn not_admitted(text: &str) -> ServerMessage {
        ServerMessage::Event(Event::Error { kind: kinds::REFUSED.into(), text: text.into() })
    }

    #[test]
    fn a_refused_terminal_is_told_so_and_nothing_connects() {
        let directory = FakeDirectory::new().with_host("bastion", AuthMethod::Password).with_host_via("web", AuthMethod::Password, &["bastion"]);
        let world = world_with(FakeEngine::new(), directory, Arc::new(FakeConfirmer::default()), MemKeychain::default());
        let admission = FakeAdmission::answering(Admitted::Refused, true);
        world.broker.set_admission(admission.clone());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.rest().1, [waiting_notice(), not_admitted(ADMISSION_REFUSED), no_status()]);
        assert_eq!(admission.asked(), [["bastion", "web"]], "asked once, about the host and the jump host in front of it");
        assert!(world.engine.events().is_empty(), "nothing connected");
        crate::ssh::testing::eventually("the session to leave the table", 5, || !world.broker.has_sessions());
    }

    #[test]
    fn an_unanswered_terminal_is_told_nobody_answered() {
        let world = world(FakeEngine::new());
        world.broker.set_admission(FakeAdmission::answering(Admitted::Unanswered, true));
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.rest().1, [waiting_notice(), not_admitted(ADMISSION_UNANSWERED), no_status()]);
        assert!(world.engine.events().is_empty(), "nothing connected");
    }

    #[test]
    fn an_admitted_terminal_opens_its_shell() {
        let world = world(FakeEngine::new());
        let admission = FakeAdmission::answering(Admitted::Yes, false);
        world.broker.set_admission(admission.clone());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() }, "nothing is said to a terminal that is not kept waiting");
        assert_eq!(admission.asked(), [["web"]]);
    }

    /// A directory whose reading of a host for the question is scripted: each one takes the next answer, and after them the
    /// directory's own. What a connect reads is the directory's own.
    struct ScriptedReadings {
        hosts: Arc<FakeDirectory>,
        answers: Mutex<std::collections::VecDeque<Result<Target, DirectoryError>>>,
    }

    impl HostDirectory for ScriptedReadings {
        fn resolve(&self, query: &HostQuery) -> Result<Target, DirectoryError> {
            self.hosts.resolve(query)
        }
        fn resolve_public(&self, query: &HostQuery) -> Result<Target, DirectoryError> {
            locked(&self.answers).pop_front().unwrap_or_else(|| self.hosts.resolve(query))
        }
        fn pinned(&self, host: &HostId) -> Result<Option<PinnedKey>, DirectoryError> {
            self.hosts.pinned(host)
        }
        fn pin(&self, host: &HostId, key: &HostKey) -> Result<(), DirectoryError> {
            self.hosts.pin(host, key)
        }
        fn replace_pin(&self, host: &HostId, previous: &HostKey, key: &HostKey) -> Result<(), DirectoryError> {
            self.hosts.replace_pin(host, previous, key)
        }
        fn password_account(&self, host: &HostId) -> String {
            self.hosts.password_account(host)
        }
    }

    /// `world`, with the readings for the question scripted as `answers` make them from the saved `web`.
    fn world_answering(answers: impl FnOnce(Target) -> Vec<Result<Target, DirectoryError>>) -> World {
        let answers = answers(pinned_web().resolve(&HostQuery::Alias("web".into())).unwrap());
        world_reading(FakeEngine::new(), pinned_web(), Arc::new(FakeConfirmer::default()), saved_password(), |gated| gated, |hosts| {
            Arc::new(ScriptedReadings { hosts, answers: Mutex::new(answers.into()) })
        })
    }

    #[test]
    fn a_host_that_cannot_be_read_for_the_question_is_not_connected_to() {
        let world = world_answering(|_| vec![Err(DirectoryError::Failed("The library could not be read.".into()))]);
        let admission = FakeAdmission::answering(Admitted::Yes, false);
        world.broker.set_admission(admission.clone());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.rest().1, [ServerMessage::Event(Event::Error { kind: kinds::HOST.into(), text: "The library could not be read.".into() }), no_status()]);
        assert!(admission.asked().is_empty());
        assert!(world.engine.events().is_empty(), "nothing connected");
    }

    #[test]
    fn a_host_that_changed_while_the_person_was_asked_is_not_connected_to() {
        let world = world_answering(|shown| {
            let mut moved = shown.clone();
            moved.hops[0].hostname = "elsewhere.example.com".into();
            vec![Ok(shown), Ok(moved)]
        });
        world.broker.set_admission(FakeAdmission::answering(Admitted::Yes, true));
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.rest().1, [waiting_notice(), not_admitted(ADMISSION_CHANGED), no_status()]);
        assert!(world.engine.events().is_empty(), "nothing connected");
    }

    #[test]
    fn a_host_that_is_not_saved_asks_nobody() {
        let world = world(FakeEngine::new());
        let admission = FakeAdmission::answering(Admitted::Refused, true);
        world.broker.set_admission(admission.clone());
        let mut client = Client::connect(&world.sock);
        client.open("mail");
        assert_eq!(client.rest().1, [ServerMessage::Event(Event::Error { kind: kinds::HOST.into(), text: "No saved host is called mail.".into() }), no_status()]);
        assert!(admission.asked().is_empty());
    }

    #[test]
    fn quitting_while_a_terminal_waits_tells_it_the_app_quit() {
        let world = world(FakeEngine::new());
        let admission = Arc::new(FakeAdmission { answer: Admitted::Unanswered, asks: true, holds: true, asked: Mutex::new(Vec::new()) });
        world.broker.set_admission(admission.clone());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.next_message(), waiting_notice());
        world.broker.end_all(Duration::from_secs(4));
        assert_eq!(client.ready_now(), told_quit());
        crate::ssh::testing::eventually("the question to be withdrawn", 5, || !world.broker.has_sessions());
        assert!(world.engine.events().is_empty(), "nothing connected");
    }

    fn pinned_web() -> FakeDirectory {
        FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", default_server_key())
    }

    fn saved_password() -> MemKeychain {
        let keychain = MemKeychain::default();
        keychain.set("host:id-web", "saved").unwrap();
        keychain
    }

    fn remote(world: &World) -> FakeShell {
        crate::ssh::testing::eventually("the shell to open", 10, || !world.engine.shells().is_empty());
        world.engine.shells().remove(0)
    }

    fn no_status() -> ServerMessage {
        ServerMessage::Exited { code: None, signal: None }
    }

    #[test]
    fn an_ssh_disconnect_while_choosing_tmux_is_retryable() {
        let world = world(FakeEngine::new());
        let mut client = Client::connect(&world.sock);
        client.hello();
        client.send(&ClientMessage::OpenTmux { host: HostQuery::Alias("web".into()), report_link: false });
        assert_eq!(client.next_message(), ServerMessage::TmuxSessions { sessions: Vec::new() });
        world.engine.disconnect_now(DisconnectReason {
            hop: Hop::new("id-web", "web", "web.example.com", 22, "deploy", AuthMethod::Password).reference(),
            kind: DisconnectKind::ConnectionLost,
            detail: "link lost".into(),
        });
        assert!(matches!(client.next_message(), ServerMessage::Event(Event::Error { kind, .. }) if kind == kinds::CONNECT));
        assert_eq!(client.next_message(), no_status());
    }

    #[test]
    fn a_client_opens_a_shell_over_the_socket_types_into_it_and_gets_its_exit_status() {
        let world = world(FakeEngine::new());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        client.type_text("ls\r");
        client.send(&ClientMessage::WindowChange { cols: 120, rows: 40 });
        let shell = remote(&world);
        shell.print(b"file.txt\r\n");
        crate::ssh::testing::eventually("the input to reach the shell", 5, || world.engine.events().contains(&FakeEvent::ShellInput(b"ls\r".to_vec())));
        crate::ssh::testing::eventually("the resize to reach the shell", 5, || world.engine.events().contains(&FakeEvent::WindowChange { cols: 120, rows: 40 }));
        shell.end(Exit::Code(5));
        let (output, messages) = client.rest();
        assert_eq!(output, b"file.txt\r\n");
        assert_eq!(messages, [ServerMessage::Exited { code: Some(5), signal: None }]);
        crate::ssh::testing::eventually("the session to be closed and forgotten", 5, || world.broker.sessions().is_empty());
        assert_eq!(world.engine.events().last(), Some(&FakeEvent::Closed));
    }

    #[test]
    fn a_grant_question_shows_the_waiting_line() {
        use crate::session::protocol::GrantPrompt;
        use crate::session::testing::FakeOwner;
        let terminal = FakeOwner::default();
        let window = Arc::new(FakeOwner::typing(&["30\nrestart app-api", "hunter2"]));
        let owner = SessionOwner { terminal: &terminal, authentication: Some(window.clone() as Arc<dyn Owner>) };
        let prompt = GrantPrompt { project: "acme-prod-123456".into(), entitlement: "prod-operate".into(), minutes: 30, justification: None, max_minutes: None, suggested: None };
        let reply = owner.ask(QuestionKind::Grant, &prompt.to_text(), true, None);
        assert!(matches!(reply, Reply::Answer(ref answer) if answer.as_str() == "30\nrestart app-api"));
        assert_eq!(locked(&terminal.notices).as_slice(), ["Waiting for you to request a Privileged Access Manager grant in Lunport."]);
        assert_eq!(window.questions(), [prompt.to_text()]);
        assert!(terminal.asked().is_empty(), "the terminal is never asked itself while the window is there");
        owner.ask(QuestionKind::Password, "deploy@web's password: ", false, None);
        assert_eq!(locked(&terminal.notices).last().map(String::as_str), Some("Waiting for you to complete SSH authentication in Lunport."));
    }

    #[test]
    fn the_client_is_told_to_look_at_the_window_while_the_host_key_is_confirmed_there() {
        let keychain = MemKeychain::default();
        keychain.set("host:id-web", "saved").unwrap();
        let world = world_with(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password), Arc::new(FakeConfirmer::deciding(vec![Decision::Trust])), keychain);
        let mut client = Client::connect(&world.sock);
        client.open("web");
        match client.next_message() {
            ServerMessage::Question(question) => {
                assert_eq!((question.kind, question.text.as_str(), question.echo, question.deadline_ms), (QuestionKind::HostKeyNotice, "Waiting for you to confirm web's host key in Lunport.", false, None));
            }
            other => panic!("expected the notice, got {other:?}"),
        }
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        assert!(world.directory.pins().contains_key(&HostId::from("id-web")));
    }

    #[test]
    fn a_password_the_login_wants_is_asked_of_the_client_and_its_answer_gets_in() {
        let directory = FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-plain".into() }).with_pin("web", default_server_key());
        let world = world_with(FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right"))), directory, Arc::new(FakeConfirmer::default()), MemKeychain::default());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        let ServerMessage::Question(question) = client.next_message() else { panic!("expected a question") };
        assert_eq!((question.kind, question.text.as_str(), question.echo), (QuestionKind::Password, "deploy@web's password: ", false));
        let deadline_ms = question.deadline_ms.expect("a deadline");
        assert!((55_000..=60_000).contains(&deadline_ms), "{deadline_ms}");
        client.answer(&question.question_id, Some("right"));
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
    }

    fn desktop_password_world(engine: FakeEngine) -> (World, Arc<crate::session::auth_window::AuthHub>) {
        use crate::session::auth_window::{AuthHub, AuthRequest, AuthSurface, NativeOwner};
        struct Surface;
        impl AuthSurface for Surface { fn changed(&self, _: &[AuthRequest]) {} }
        let world = world_with(engine, pinned_web(), Arc::new(FakeConfirmer::default()), MemKeychain::default());
        let hub = Arc::new(AuthHub::default());
        world.broker.set_authentication_owner({ let hub = Arc::clone(&hub); Arc::new(move |id, cancel| Arc::new(NativeOwner {
            ai: None,
            hub: Arc::clone(&hub), surface: Arc::new(Surface), request_id: format!("terminal-{id}"), cancel,
        })) });
        (world, hub)
    }

    fn desktop_question(hub: &crate::session::auth_window::AuthHub) -> crate::session::auth_window::AuthRequest {
        let end = Instant::now() + Duration::from_secs(3);
        while hub.pending().is_empty() && Instant::now() < end { std::thread::sleep(Duration::from_millis(5)); }
        hub.pending().into_iter().next().expect("a fresh App question")
    }

    #[test]
    fn desktop_password_is_answered_in_the_app_with_trusted_hop_context() {
        let (world, hub) = desktop_password_world(FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right"))));
        let mut client = Client::connect(&world.sock);
        client.open("web");
        let end = Instant::now() + Duration::from_secs(3);
        while hub.pending().is_empty() && Instant::now() < end { std::thread::sleep(Duration::from_millis(5)); }
        let pending = hub.pending();
        if pending.is_empty() { drop(client); panic!("Desktop password must appear in the App, not the terminal"); }
        let question = &pending[0];
        assert_eq!(question.request_id, "terminal-1");
        assert_eq!(question.kind, "password");
        assert!(!question.echo);
        let hop = question.hop.as_ref().expect("trusted host attribution");
        assert_eq!((hop.host_id.as_str(), hop.alias.as_str(), hop.user.as_str()), ("id-web", "web", "deploy"));
        hub.resolve(&question.id, Some(Zeroizing::new("right".into()))).unwrap();
        loop {
            match client.next_message() {
                ServerMessage::Opened { .. } => break,
                ServerMessage::Question(q) => assert_eq!(q.kind, QuestionKind::HostKeyNotice, "no secret question is sent to the terminal"),
                ServerMessage::Event(Event::Banner { .. }) => {},
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(hub.pending().is_empty());
        assert!(world.broker.keychain.get("host:id-web").unwrap().is_none(), "one-time answers are not saved");
    }

    #[test]
    fn desktop_password_retries_use_fresh_questions_and_do_not_persist_rejected_answers() {
        let (world, hub) = desktop_password_world(FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right"))).with_banner("Authorized use only."));
        let mut client = Client::connect(&world.sock);
        client.open("web");
        let first = desktop_question(&hub);
        hub.resolve(&first.id, Some(Zeroizing::new("wrong".into()))).unwrap();
        let retry = desktop_question(&hub);
        assert_ne!(retry.id, first.id);
        assert_eq!(retry.hop.as_ref().unwrap().host_id, first.hop.as_ref().unwrap().host_id);
        assert!(world.broker.keychain.get("host:id-web").unwrap().is_none());
        hub.resolve(&retry.id, Some(Zeroizing::new("right".into()))).unwrap();
        let mut banner = false;
        loop {
            match client.next_message() {
                ServerMessage::Opened { .. } => break,
                ServerMessage::Question(q) => assert_eq!(q.kind, QuestionKind::HostKeyNotice),
                ServerMessage::Event(Event::Banner { text }) => { if text == "Authorized use only." { banner = true; } },
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(banner, "server banners remain in the terminal");
        assert!(hub.pending().is_empty());
    }

    #[test]
    fn desktop_password_is_cancelled_when_the_terminal_disappears_or_the_app_answer_is_cancelled() {
        for terminal_gone in [true, false] {
            let (world, hub) = desktop_password_world(FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right"))));
            let mut client = Client::connect(&world.sock);
            client.open("web");
            let question = desktop_question(&hub);
            if terminal_gone { drop(client); }
            else {
                hub.resolve(&question.id, None).unwrap();
                let (_, messages) = client.rest();
                assert!(messages.iter().any(|message| matches!(message, ServerMessage::Event(Event::Error { kind, .. }) if kind == kinds::AUTH || kind == CANCELLED)));
                assert!(messages.iter().any(|message| matches!(message, ServerMessage::Exited { code: None, .. })));
            }
            crate::ssh::testing::eventually("native question and session to be forgotten", 3, || hub.pending().is_empty() && world.broker.sessions().is_empty());
            assert!(hub.resolve(&question.id, Some(Zeroizing::new("late".into()))).is_err());
            assert!(world.engine.shells().is_empty());
            assert!(world.broker.keychain.get("host:id-web").unwrap().is_none());
        }
    }

    #[test]
    fn an_unavailable_native_question_exits_the_waiting_terminal() {
        use crate::session::testing::FakeOwner;
        let directory = FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-plain".into() }).with_pin("web", default_server_key());
        let world = world_with(FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right"))), directory, Arc::new(FakeConfirmer::default()), MemKeychain::default());
        world.broker.set_authentication_owner(Arc::new(|_, _| Arc::new(FakeOwner::answering(vec![Reply::Gone]))));
        let mut client = Client::connect(&world.sock);
        client.open("web");
        let (_, messages) = client.rest();
        assert!(messages.iter().any(|message| matches!(message, ServerMessage::Exited { code: None, .. })));
        assert!(!messages.iter().any(|message| matches!(message, ServerMessage::Opened { .. })));
    }

    #[test]
    fn a_cancelled_question_ends_the_connect_with_an_error_and_no_exit_status() {
        let directory = FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-plain".into() }).with_pin("web", default_server_key());
        let world = world_with(FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right"))), directory, Arc::new(FakeConfirmer::default()), MemKeychain::default());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        let ServerMessage::Question(question) = client.next_message() else { panic!("expected a question") };
        client.answer(&question.question_id, None);
        assert_eq!(
            client.rest().1,
            [
                ServerMessage::Event(Event::Error { kind: kinds::AUTH.into(), text: "Authentication for web was abandoned (the password was not given).".into() }),
                no_status(),
            ]
        );
    }

    #[test]
    fn a_host_that_cannot_be_connected_is_an_error_then_an_exit_without_a_status() {
        let world = world(FakeEngine::new());
        let mut client = Client::connect(&world.sock);
        client.open("mail");
        assert_eq!(client.rest().1, [ServerMessage::Event(Event::Error { kind: kinds::HOST.into(), text: "No saved host is called mail.".into() }), no_status()]);
    }

    #[test]
    fn another_protocol_version_exec_and_the_mcp_client_are_refused_by_name() {
        let world = world(FakeEngine::new());
        let refused = |messages: &[ClientMessage]| {
            let mut client = Client::connect(&world.sock);
            for message in messages {
                client.send(message);
            }
            client.rest().1
        };
        let error = |kind: &str, text: &str| vec![ServerMessage::Event(Event::Error { kind: kind.into(), text: text.into() })];
        assert_eq!(
            refused(&[ClientMessage::Hello { client: ClientKind::Connect, version: 2, client_info: None }]),
            error(kinds::PROTOCOL, "This lunport speaks protocol 2 and the Lunport that is running speaks 1. Quit Lunport and open it again.")
        );
        assert_eq!(refused(&[ClientMessage::Hello { client: ClientKind::Mcp, version: PROTOCOL_VERSION, client_info: None }]), error(kinds::UNSUPPORTED, "The MCP adapter cannot use Lunport's sessions yet."));
        assert_eq!(
            refused(&[ClientMessage::Hello { client: ClientKind::Connect, version: PROTOCOL_VERSION, client_info: None }, ClientMessage::Exec {}]),
            error(kinds::UNSUPPORTED, "Running a command through Lunport's sessions is not supported yet.")
        );
        assert_eq!(refused(&[ClientMessage::Close]), error(kinds::PROTOCOL, "The first message must be hello."));
        assert!(world.engine.events().is_empty(), "nothing was connected");
    }

    #[test]
    fn connect_audit_preserves_exit_status_without_terminal_output(){
        let world=world(FakeEngine::new());let entries=Arc::new(Mutex::new(Vec::new()));let recorded=entries.clone();world.broker.set_audit(Arc::new(move|e|recorded.lock().unwrap().push(e)));
        let mut client=Client::connect(&world.sock);client.open("web");assert!(matches!(client.next_message(),ServerMessage::Opened{..}));remote(&world).print(b"CONNECT_OUTPUT_SENTINEL");remote(&world).end(Exit::Code(7));client.rest();
        crate::ssh::testing::eventually("connect audit completion",5,||!entries.lock().unwrap().is_empty());let entries=entries.lock().unwrap();assert_eq!(entries.len(),1);let e=&entries[0];assert_eq!(e.client,"connect");assert_eq!(e.command,"");assert_eq!(e.host_id.as_deref(),Some("id-web"));assert_eq!(e.exit_code,Some(7));assert_eq!(e.ended.as_deref(),Some("exited"));assert_eq!(e.outcome,"allowed");assert!(!serde_json::to_string(e).unwrap().contains("CONNECT_OUTPUT_SENTINEL"));
    }

    #[test]
    fn a_session_is_listed_while_it_runs() {
        let world = world(FakeEngine::new());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        let sessions = world.broker.sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!((sessions[0].id, sessions[0].alias.as_str(), sessions[0].host_id.as_ref().map(HostId::as_str)), (1, "web", Some("id-web")));
        assert_eq!(sessions[0].state, SessionState::Open);
        assert!(world.broker.has_sessions());
        remote(&world).end(Exit::Code(0));
        client.rest();
        crate::ssh::testing::eventually("the session to be forgotten", 5, || !world.broker.has_sessions());
    }

    /// The terminal was closed: the broker sees the end of the connection and closes the session.
    #[test]
    fn when_the_client_goes_away_its_session_is_closed() {
        let world = world(FakeEngine::new());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        remote(&world).print(b"$ ");
        drop(client);
        crate::ssh::testing::eventually("the session to be closed", 10, || world.engine.events().contains(&FakeEvent::Closed));
        assert_eq!(world.engine.events().iter().filter(|event| **event == FakeEvent::ShellClosed).count(), 1, "the shell is closed once");
        crate::ssh::testing::eventually("and forgotten", 5, || !world.broker.has_sessions());
    }

    /// The client left while the window asked about the host key: the question is withdrawn and nothing more is connected.
    #[test]
    fn the_window_stops_waiting_when_the_client_goes_away() {
        let confirmer = Arc::new(WaitingConfirmer::default());
        let world = world_with(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password), Arc::clone(&confirmer) as Arc<dyn HostKeyConfirmer>, MemKeychain::default());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        // The password is asked first (the hop starts with it); the host key comes next, and with it the notice that the window has it.
        let ServerMessage::Question(question) = client.next_message() else { panic!("expected the password question") };
        assert_eq!(question.kind, QuestionKind::Password);
        client.answer(&question.question_id, Some("typed"));
        let ServerMessage::Question(notice) = client.next_message() else { panic!("expected the notice about the window") };
        assert_eq!(notice.kind, QuestionKind::HostKeyNotice);
        crate::ssh::testing::eventually("the window to be asked", 5, || *locked(&confirmer.asked) == 1);
        drop(client);
        crate::ssh::testing::eventually("the window to be told its question is withdrawn", 5, || *locked(&confirmer.withdrawn));
        assert_eq!(*locked(&confirmer.asked), 1, "asked once, and not again");
        crate::ssh::testing::eventually("the connect to give up", 10, || !world.broker.has_sessions());
        assert!(world.engine.events().is_empty(), "nothing was connected");
    }

    /// The IPC server gives every connection a read timeout (an agent connection that idles is dropped); a session must not inherit it.
    #[test]
    fn an_idle_session_is_not_ended_by_a_read_timeout() {
        let world = world(FakeEngine::new());
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        theirs.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        // The read timeout is an option of the socket, shared by every handle of it: this one shows what the broker leaves it at.
        let probe = theirs.try_clone().unwrap();
        let broker = Arc::clone(&world.broker);
        std::thread::spawn(move || broker.serve(theirs, None));
        write_control(&mut ours, &ClientMessage::Hello { client: ClientKind::Connect, version: PROTOCOL_VERSION, client_info: None }).unwrap();
        write_control(&mut ours, &ClientMessage::OpenShell { host: HostQuery::Alias("web".into()), pty: PtyRequest { cols: 80, rows: 24, term: "dumb".into() }, report_link: false }).unwrap();
        let mut client = Client { stream: ours };
        client.stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        assert_eq!(probe.read_timeout().unwrap(), None, "the connection of an open session has no read timeout at all");
        std::thread::sleep(Duration::from_millis(800));
        client.stream.write_all(&[0, 0, 0, 3, crate::session::protocol::DATA, b'o', b'k']).unwrap();
        crate::ssh::testing::eventually("input after the idle time to reach the shell", 5, || world.engine.events().contains(&FakeEvent::ShellInput(b"ok".to_vec())));
        assert!(world.broker.has_sessions());
    }

    /// Quitting the app ends every session; each client is told why.
    #[test]
    fn quitting_ends_every_session_and_tells_each_client_why() {
        let world = world(FakeEngine::new());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        remote(&world).print(b"$ ");
        let started = Instant::now();
        world.broker.end_all(Duration::from_secs(10));
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        assert!(!world.broker.has_sessions());
        assert_eq!(client.rest().1, [ServerMessage::Event(Event::Disconnected { reason: "Lunport quit, so the connection to web was closed.".into() }), no_status()]);
    }

    /// The whole way with the real engine: a client asks the broker for a shell on a scratch OpenSSH, the host key is confirmed in the
    /// (scripted) window and pinned, the shell runs a command, and its exit status comes back.
    #[test]
    fn a_real_shell_on_a_scratch_sshd_through_the_socket() {
        let Some(tools) = crate::ssh::testing::harness::tools() else { return };
        let server = crate::ssh::testing::fixture::Server::start(&tools, &[crate::ssh::testing::fixture::SH_SHELL]);
        let directory = Arc::new(FakeDirectory::new().with_hop(server.hop_with("lab", server.sshd.port, AuthMethod::Key { key_id: "k1".into() })));
        let broker = Broker::new(
            Arc::new(crate::ssh::russh_engine::RusshEngine::new()),
            Arc::clone(&directory) as Arc<dyn HostDirectory>,
            Arc::new(FakeKeys::new().with_key("k1", "lab key", &server.key.private_text)),
            Arc::new(MemKeychain::default()),
            Arc::new(FakeConfirmer::deciding(vec![Decision::Trust])),
        );
        let dir = tempfile::Builder::new().prefix("sb").tempdir_in("/tmp").unwrap();
        crate::ipc::server::listen_unix(&dir.path().join("ipc"), broker.handler()).unwrap();
        let mut client = Client::connect(&dir.path().join("ipc").join("sock"));
        client.open("lab");
        assert!(matches!(client.next_message(), ServerMessage::Question(Question { kind: QuestionKind::HostKeyNotice, .. })));
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        assert_eq!(directory.pins().get(&HostId::from("host-lab")).map(|pin| pin.key.clone()), Some(server.host_key()), "the key the server presented is pinned");

        let mut seen = Vec::new();
        let mut read_until = |client: &mut Client, needle: &str| {
            while !String::from_utf8_lossy(&seen).contains(needle) {
                match client.next() {
                    Some(Got::Data(bytes)) => seen.extend(bytes),
                    other => panic!("waiting for {needle:?}, got {other:?} after {:?}", String::from_utf8_lossy(&seen)),
                }
            }
        };
        read_until(&mut client, "$ ");
        client.type_text("echo LUNPORT_$((6*7))\r");
        read_until(&mut client, "LUNPORT_42");
        client.type_text("exit 7\r");
        assert_eq!(client.rest().1, [ServerMessage::Exited { code: Some(7), signal: None }]);
        crate::ssh::testing::eventually("the session to be forgotten", 10, || !broker.has_sessions());
    }

    #[test]
    fn the_requester_chain_leaves_out_lunports_own_executable() {
        let process = |pid: u32, path: &str| ProcInfo { pid, ppid: pid + 1, path: Some(path.into()), argv: vec![path.into()] };
        let own = Path::new("/Applications/Lunport.app/Contents/MacOS/lunport");
        let chain = vec![process(10, "/Applications/Lunport.app/Contents/MacOS/lunport"), process(11, "/bin/zsh"), process(12, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")];
        let kept = without_own_executable(chain, Some(own));
        assert_eq!(kept.iter().map(|process| process.pid).collect::<Vec<_>>(), [11, 12]);
        assert_eq!(without_own_executable(vec![process(10, "/usr/bin/ssh")], None).len(), 1, "nothing to leave out when the own path is unknown");
    }

    /// A question larger than a frame is not written (nothing of it reaches the stream), the owner answers `Gone` at once, and the stream
    /// is still good for what comes next: the frame limit is the broker's own, not a sign that the client is gone.
    #[test]
    fn an_oversized_question_is_gone_writes_nothing_and_leaves_the_stream_usable() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let owner = ConnectionOwner::new(Arc::new(FrameLink::new(theirs)));
        let started = Instant::now();
        let reply = owner.ask(QuestionKind::Interactive, &"x".repeat(MAX_FRAME), false, Some(Instant::now() + Duration::from_secs(30)));
        assert!(matches!(reply, Reply::Gone), "{reply:?}");
        assert!(started.elapsed() < Duration::from_secs(2), "it did not wait for its deadline: {:?}", started.elapsed());
        assert!(locked(&owner.questions).waiting.is_empty(), "the question is forgotten");
        owner.host_key_notice("after");
        ours.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        match read_frame(&mut ours).unwrap() {
            Some(Frame::Control(payload)) => match decode::<ServerMessage>(&payload).unwrap() {
                ServerMessage::Question(question) => assert_eq!((question.kind, question.text.as_str()), (QuestionKind::HostKeyNotice, "after"), "the first thing on the stream"),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    fn quit_sentence() -> ServerMessage {
        ServerMessage::Event(Event::Disconnected { reason: "Lunport quit, so the connection to web was closed.".into() })
    }

    /// What a client has been told, and can read at once, when `end_all` is done with it: the quit sentence and `exited`, and the
    /// connection is closed after them.
    fn told_quit() -> (Vec<Got>, bool) {
        (vec![Got::Message(quit_sentence()), Got::Message(no_status())], true)
    }

    /// A client that is being asked a question (here the password) has a session as much as one
    /// whose shell is open. The app does not quit under it without saying why, and the window it closes does not quit the app.
    #[test]
    fn a_client_at_a_password_question_has_a_session_and_is_told_why_when_the_app_quits() {
        let directory = FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-plain".into() }).with_pin("web", default_server_key());
        let world = world_with(FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right"))), directory, Arc::new(FakeConfirmer::default()), MemKeychain::default());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        let ServerMessage::Question(question) = client.next_message() else { panic!("expected the password question") };
        assert_eq!(question.kind, QuestionKind::Password);
        assert!(world.broker.has_sessions(), "a client at a question has a session");
        let sessions = world.broker.sessions();
        assert_eq!(
            (sessions.len(), sessions[0].id, sessions[0].alias.as_str(), sessions[0].host_id.clone(), sessions[0].state),
            (1, 1, "web", None, SessionState::Connecting),
            "listed as connecting, under the alias the client asked for, before the host has been looked up"
        );
        world.broker.end_all(Duration::from_secs(5));
        assert_eq!(client.rest().1, [quit_sentence(), no_status()]);
        crate::ssh::testing::eventually("the session to be forgotten", 5, || !world.broker.has_sessions());
        assert!(world.engine.events().is_empty(), "nothing was connected");
    }

    /// What the app tells a client it ends is read before the end of the connection, and `end_all` does not return before the client
    /// has been told: here the client's connection is busy, so the telling has to wait, while the session's own thread (woken by the
    /// cancel) is done with its connect long before. That thread ending is not the telling: the app exits when `end_all` returns, so it
    /// is not let go before, and the thread must not close the connection under the telling either.
    #[test]
    fn the_connection_of_a_client_the_app_told_it_is_quitting_is_closed_after_it_was_told() {
        let directory = FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-plain".into() }).with_pin("web", default_server_key());
        let world = world_with(FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right"))), directory, Arc::new(FakeConfirmer::default()), MemKeychain::default());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        let ServerMessage::Question(_) = client.next_message() else { panic!("expected the password question") };
        let link = Arc::clone(&locked(&world.broker.table).entries[&1].conn.link);
        let busy = locked(&link.writer);
        let ending = {
            let broker = Arc::clone(&world.broker);
            std::thread::spawn(move || broker.end_all(Duration::from_secs(10)))
        };
        // Long enough for the session's thread to be over: the cancel wakes its question at once.
        std::thread::sleep(Duration::from_millis(300));
        assert!(!ending.is_finished(), "end_all returned while its client had not been told");
        assert!(world.broker.has_sessions(), "the session stays in the table until its client has been told");
        drop(busy);
        ending.join().unwrap();
        assert_eq!(client.ready_now(), told_quit(), "all of it can be read at the moment end_all returns, and the connection is closed after it");
        assert!(!world.broker.has_sessions());
    }

    /// The app exits as soon as `end_all` returns, so every client it ended has been told by then, not a few microseconds later (the
    /// session's thread, woken by the cancel, used to empty the table before the telling thread had written a byte).
    #[test]
    fn when_end_all_returns_the_clients_of_the_connecting_sessions_have_been_told_and_their_connections_closed() {
        for run in 1..=30 {
            let directory = FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-plain".into() }).with_pin("web", default_server_key());
            let world = world_with(FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right"))), directory, Arc::new(FakeConfirmer::default()), MemKeychain::default());
            let mut client = Client::connect(&world.sock);
            client.open("web");
            let ServerMessage::Question(_) = client.next_message() else { panic!("expected the password question") };
            world.broker.end_all(Duration::from_secs(5));
            assert_eq!(client.ready_now(), told_quit(), "run {run}");
            assert!(!world.broker.has_sessions(), "run {run}");
        }
    }

    /// The engine's connect cannot be interrupted, and the app does not wait for it: the client is told, and the session leaves the
    /// table, while the connect goes on. (The thread that runs it closes what it connects, when it gets through.)
    #[test]
    fn end_all_does_not_wait_for_an_engine_connect_that_cannot_be_interrupted() {
        let world = world_gated(FakeEngine::new(), pinned_web(), Arc::new(FakeConfirmer::default()), saved_password(), |gated| gated.holding_connects());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        crate::ssh::testing::eventually("the connect to be going on", 5, || world.gates.connect.entered() == 1);
        let control = Arc::clone(&locked(&world.broker.table).entries[&1].conn.control);
        let started = Instant::now();
        world.broker.end_all(Duration::from_secs(4));
        assert!(started.elapsed() < Duration::from_secs(2), "end_all waited for the connect: {:?}", started.elapsed());
        assert_eq!(client.ready_now(), told_quit());
        assert!(!world.broker.has_sessions(), "the session is gone from the table while its connect goes on");
        assert!(world.engine.events().is_empty(), "the connect has not finished");
        world.gates.connect.release();
        crate::ssh::testing::eventually("everything of the session to be over", 5, || Arc::strong_count(&control) == 1);
        assert_eq!(world.engine.events(), [FakeEvent::Connect { aliases: vec!["web".into()] }, FakeEvent::Closed], "connected, closed at once, and no shell opened");
    }

    /// The same while the shell is being opened, which can take seconds: the shell is closed once the engine has opened it, the client was
    /// never told it opened, and is told why it ended.
    #[test]
    fn a_client_whose_shell_is_still_opening_when_the_app_quits_is_told_why_and_loses_the_shell() {
        let keychain = saved_password();
        let world = world_gated(FakeEngine::new().with_shell_output(b"$ "), pinned_web(), Arc::new(FakeConfirmer::default()), keychain, |gated| gated.holding_shells());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        crate::ssh::testing::eventually("the shell to be being opened", 5, || world.gates.shell.entered() == 1);
        assert!(world.broker.has_sessions());
        let control = Arc::clone(&locked(&world.broker.table).entries[&1].conn.control);
        let ending = {
            let broker = Arc::clone(&world.broker);
            std::thread::spawn(move || broker.end_all(Duration::from_secs(10)))
        };
        // The shell may only open once the app has said why the session ends: that is the case this test is about.
        crate::ssh::testing::eventually("the session to be ended while its shell is being opened", 5, || control.quit_reason().is_some());
        world.gates.shell.release();
        ending.join().unwrap();
        assert_eq!(client.rest(), (Vec::new(), vec![quit_sentence(), no_status()]), "never told the shell opened, and its prompt was not passed on");
        let events = world.engine.events();
        assert_eq!(&events[1..], [FakeEvent::ShellOpened { term: "xterm-256color".into(), cols: 80, rows: 24 }, FakeEvent::ShellClosed, FakeEvent::Closed], "{events:?}");
        assert!(!world.broker.has_sessions());
    }

    /// A connect that is still going on when the app starts to quit: the client is told at once (the engine's connect cannot be
    /// interrupted, and the app does not wait for it), and when the connect finishes meanwhile it ends at once: no shell is opened.
    #[test]
    fn a_connect_that_finishes_after_the_app_started_to_quit_ends_at_once_and_its_client_was_told_meanwhile() {
        let world = world_gated(FakeEngine::new(), pinned_web(), Arc::new(FakeConfirmer::default()), saved_password(), |gated| gated.holding_connects());
        let mut client = Client::connect(&world.sock);
        client.stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        client.open("web");
        crate::ssh::testing::eventually("the connect to be going on", 5, || world.gates.connect.entered() == 1);
        let control = Arc::clone(&locked(&world.broker.table).entries[&1].conn.control);
        let ending = {
            let broker = Arc::clone(&world.broker);
            std::thread::spawn(move || broker.end_all(Duration::from_secs(10)))
        };
        assert_eq!(client.next_message(), quit_sentence(), "told while the engine is still connecting");
        assert_eq!(client.next_message(), no_status());
        assert!(world.engine.events().is_empty(), "the connect has not finished");
        world.gates.connect.release();
        ending.join().unwrap();
        assert_eq!(client.rest(), (Vec::new(), Vec::new()), "nothing more is said");
        // `end_all` does not wait for the session's thread, so the connect that got through is closed in its own time.
        crate::ssh::testing::eventually("everything of the session to be over", 5, || Arc::strong_count(&control) == 1);
        assert_eq!(world.engine.events(), [FakeEvent::Connect { aliases: vec!["web".into()] }, FakeEvent::Closed], "connected, and closed at once: no shell");
        assert!(!world.broker.has_sessions());
    }

    /// A client that asks for a shell after the app started to quit gets the same answer.
    #[test]
    fn a_client_that_asks_for_a_shell_while_the_app_quits_is_told_so() {
        let world = world(FakeEngine::new());
        world.broker.end_all(Duration::from_millis(10));
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.rest().1, [quit_sentence(), no_status()]);
        assert!(world.engine.events().is_empty(), "nothing was connected");
    }

    /// A `Conn` on a socket pair, for the tests of the table: the client's end is returned too.
    fn conn_on_a_socket_pair(id: u64) -> (Conn, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let link = Arc::new(FrameLink::new(theirs.try_clone().unwrap()));
        let conn = Conn {
            requester_id:None,
            id,
            link: Arc::clone(&link),
            closer: Arc::new(theirs),
            owner: Arc::new(ConnectionOwner::new(link)),
            control: Arc::new(ShellControl::new()),
            cancel: CancelToken::default(),
        };
        (conn, ours)
    }

    /// The client of a session that is still connecting is told how the connect ended by one of two parties, `end_all` (the app is
    /// quitting) or the session's thread (it failed), and by one only; and a connect that has a session by then does not make it an open one.
    #[test]
    fn the_outcome_of_a_connect_is_told_by_one_party_and_a_session_told_the_app_quit_is_not_opened() {
        let world = world(FakeEngine::new());
        let web = Hop::new("id-web", "web", "web.example.com", 22, "deploy", AuthMethod::Password);
        let query = HostQuery::Alias("web".into());

        let (failing, mut failing_client) = conn_on_a_socket_pair(1);
        assert!(world.broker.enter(&failing, &query, None));
        assert!(world.broker.claim(1), "the first to tell");
        assert!(!world.broker.claim(1), "and nobody after it");
        assert!(!world.broker.promote(1, &web), "a session whose client was told the connect failed is not opened");
        assert_eq!(world.broker.forget(1), Told::BySession);
        // `failing` still holds the connection: only `forget` can have closed it.
        failing_client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert!(matches!(read_frame(&mut failing_client), Ok(None)), "the connection is closed by the time its entry is out of the table");

        let (quitting, mut client) = conn_on_a_socket_pair(2);
        assert!(world.broker.enter(&quitting, &query, None));
        // The client's connection is busy, so the telling by `end_all` waits; the entry stays until it has told the client.
        let busy = locked(&quitting.link.writer);
        world.broker.end_all(Duration::ZERO);
        assert!(!world.broker.claim(2), "end_all told it first");
        assert!(!world.broker.promote(2, &web), "a connect that finishes after end_all started does not make an open session");
        assert_eq!(world.broker.forget(2), Told::ByEndAll, "the session's thread ending says who tells the client");
        assert!(world.broker.has_sessions(), "and leaves the entry to the telling, which removes it once the client has been told");
        drop(busy);
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut told = Vec::new();
        while let Some(Frame::Control(payload)) = read_frame(&mut client).unwrap() {
            told.push(decode::<ServerMessage>(&payload).unwrap());
        }
        assert_eq!(told, [quit_sentence(), no_status()]);
        crate::ssh::testing::eventually("the entry to leave once its client was told", 5, || !world.broker.has_sessions());
        assert!(!world.broker.claim(2), "a session whose client end_all told stays told, also when its entry is gone");
        assert!(!world.broker.promote(2, &web), "nor is a session whose entry is gone made an open one");
        assert!(!world.broker.enter(&conn_on_a_socket_pair(3).0, &query, None), "and no session is started once the app is quitting");
    }

    /// A question asked after the owner was told the client is gone is not written and not waited for
    /// (the client may have sent `close` and not hung up yet).
    #[test]
    fn a_question_asked_after_the_client_is_gone_is_neither_written_nor_waited_for() {
        let (mut ours, theirs) = client_and_broker_ends();
        let owner = ConnectionOwner::new(Arc::new(FrameLink::new(theirs)));
        owner.gone();
        let started = Instant::now();
        let reply = owner.ask(QuestionKind::Password, "p", false, Some(Instant::now() + Duration::from_secs(3)));
        assert!(matches!(reply, Reply::Gone), "{reply:?}");
        assert!(started.elapsed() < Duration::from_secs(1), "it did not wait for its deadline: {:?}", started.elapsed());
        // Nothing was written: with the owner dropped the stream ends, and that is the first thing the client reads.
        drop(owner);
        assert!(matches!(read_frame(&mut ours), Ok(None)), "no question was written");
    }

    /// The two ends of a connection for a test of the broker's side of it: the client's end has a read timeout, so that a test which
    /// waits for something that was not written fails instead of hanging. (It is set now: macOS refuses to set it on a socket whose
    /// peer is gone.)
    fn client_and_broker_ends() -> (UnixStream, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        ours.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (ours, theirs)
    }

    /// Everything that was written to the client, until its stream ends: the owner (and with it the link) has to be dropped first.
    fn written_to(ours: &mut UnixStream) -> Vec<ServerMessage> {
        let mut told = Vec::new();
        while let Some(frame) = read_frame(ours).unwrap() {
            match frame {
                Frame::Control(payload) => told.push(decode::<ServerMessage>(&payload).unwrap()),
                Frame::Data(bytes) => panic!("unexpected output: {:?}", bytes.to_vec()),
            }
        }
        told
    }

    /// A banner or a notice for a client that is gone is not written: it would come after the sentence that ends the session, or in the
    /// middle of it.
    #[test]
    fn a_banner_or_a_notice_for_a_client_that_is_gone_is_not_written() {
        let (mut ours, theirs) = client_and_broker_ends();
        let owner = ConnectionOwner::new(Arc::new(FrameLink::new(theirs)));
        owner.banner("early");
        owner.gone();
        owner.banner("late");
        owner.host_key_notice("late");
        drop(owner);
        assert_eq!(written_to(&mut ours), [ServerMessage::Event(Event::Banner { text: "early".into() })], "only what came before the client was gone");
    }

    /// `exited` is the last thing a client is told: a thread that did not know the session was over (it passed its check just before
    /// `end_all` ended it) says what it had to say after it, and it is not written.
    #[test]
    fn nothing_is_written_to_a_client_after_exited() {
        let (mut ours, theirs) = client_and_broker_ends();
        let link = Arc::new(FrameLink::new(theirs));
        let owner = ConnectionOwner::new(Arc::clone(&link));
        say_quit(link.as_ref(), "web");
        owner.banner("late");
        owner.host_key_notice("late");
        let reply = owner.ask(QuestionKind::Password, "p", false, Some(Instant::now() + Duration::from_secs(3)));
        assert!(matches!(reply, Reply::Gone), "a question that cannot be written is not waited for: {reply:?}");
        assert!(link.send_data(b"late").is_err(), "no output either");
        drop(owner);
        drop(link);
        assert_eq!(written_to(&mut ours), [quit_sentence(), no_status()]);

        // Not within one sequence either.
        let (mut ours, theirs) = client_and_broker_ends();
        let link = FrameLink::new(theirs);
        let late = ServerMessage::Event(Event::Banner { text: "late".into() });
        assert!(link.send_all(&[no_status(), late]).is_err());
        drop(link);
        assert_eq!(written_to(&mut ours), [no_status()]);
    }

    /// A client link that records how it was handed its messages: each call, with the messages of it.
    #[derive(Default)]
    struct CallRecorder {
        calls: Mutex<Vec<Vec<ServerMessage>>>,
    }

    impl ClientLink for CallRecorder {
        fn send(&self, message: &ServerMessage) -> std::io::Result<()> {
            locked(&self.calls).push(vec![message.clone()]);
            Ok(())
        }
        fn send_all(&self, messages: &[ServerMessage]) -> std::io::Result<()> {
            locked(&self.calls).push(messages.to_vec());
            Ok(())
        }
        fn send_data(&self, _bytes: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What ends a session is an explanation and `exited`; they are handed to the link together, so that nothing is written between them.
    #[test]
    fn what_ends_a_session_is_handed_to_the_link_as_one_piece() {
        let link = CallRecorder::default();
        say_quit(&link, "web");
        could_not_open(&link, kinds::CONNECT, "Lunport could not start the session.");
        assert_eq!(
            *locked(&link.calls),
            [vec![quit_sentence(), no_status()], vec![ServerMessage::Event(Event::Error { kind: kinds::CONNECT.into(), text: "Lunport could not start the session.".into() }), no_status()]]
        );
    }

    /// The messages of one `send_all` follow each other on the wire, however many threads write meanwhile.
    #[test]
    fn the_messages_of_one_send_all_are_written_with_nothing_between_them() {
        let (mut ours, theirs) = client_and_broker_ends();
        let link = Arc::new(FrameLink::new(theirs));
        let banner = |text: &str| ServerMessage::Event(Event::Banner { text: text.to_string() });
        let stop = Arc::new(AtomicBool::new(false));
        let others: Vec<_> = (0..4)
            .map(|_| {
                let (link, stop) = (Arc::clone(&link), Arc::clone(&stop));
                std::thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        let _ = link.send(&banner("other"));
                    }
                })
            })
            .collect();
        let reader = std::thread::spawn(move || written_to(&mut ours));
        for _ in 0..500 {
            link.send_all(&[banner("first"), banner("second")]).unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        for other in others {
            other.join().unwrap();
        }
        drop(link);
        let texts: Vec<String> = reader.join().unwrap().into_iter().map(|message| if let ServerMessage::Event(Event::Banner { text }) = message { text } else { panic!("{message:?}") }).collect();
        assert_eq!(texts.iter().filter(|text| *text == "first").count(), 500);
        for (at, text) in texts.iter().enumerate() {
            if text == "first" {
                assert_eq!(texts.get(at + 1).map(String::as_str), Some("second"), "something was written between the two messages, at {at}");
            }
        }
    }

    /// A message too large for a frame is not written at all and leaves the stream in step: the ones after it are still written (the
    /// `exited` that ends the session must reach the client), and the caller is told.
    #[test]
    fn a_message_too_large_for_a_frame_does_not_keep_the_ones_after_it_from_being_written() {
        let (mut ours, theirs) = client_and_broker_ends();
        let link = FrameLink::new(theirs);
        let huge = ServerMessage::Event(Event::Banner { text: "x".repeat(MAX_FRAME) });
        let error = link.send_all(&[huge, no_status()]).expect_err("the first message does not fit");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        drop(link);
        assert_eq!(written_to(&mut ours), [no_status()]);
    }

    /// An answer is used by the question it names while that waits; to an unknown or an overdue question it is dropped, and an answer
    /// that is also marked as cancelled is a cancel.
    #[test]
    fn an_answer_reaches_the_question_it_names_and_a_late_or_unknown_one_is_dropped() {
        let (_ours, theirs) = UnixStream::pair().unwrap();
        let owner = Arc::new(ConnectionOwner::new(Arc::new(FrameLink::new(theirs))));
        let typed = |text: &str| Some(Zeroizing::new(text.to_string()));
        let ask = |owner: &Arc<ConnectionOwner>, wait: Duration| {
            let owner = Arc::clone(owner);
            std::thread::spawn(move || owner.ask(QuestionKind::Password, "p", false, Some(Instant::now() + wait)))
        };
        let waiting = |owner: &ConnectionOwner| locked(&owner.questions).waiting.len();

        let asking = ask(&owner, Duration::from_secs(10));
        crate::ssh::testing::eventually("the question to wait", 5, || waiting(&owner) == 1);
        owner.answer("q99", typed("nobody asked"), false);
        assert_eq!(waiting(&owner), 1, "an answer to a question nobody asked is dropped");
        owner.answer("q1", typed("right"), false);
        assert!(matches!(asking.join().unwrap(), Reply::Answer(answer) if answer.as_str() == "right"));

        let asking = ask(&owner, Duration::from_secs(10));
        crate::ssh::testing::eventually("the question to wait", 5, || waiting(&owner) == 1);
        owner.answer("q2", typed("typed, then Ctrl-C"), true);
        assert!(matches!(asking.join().unwrap(), Reply::Cancelled));

        let asking = ask(&owner, Duration::from_millis(100));
        assert!(matches!(asking.join().unwrap(), Reply::TimedOut));
        owner.answer("q3", typed("too late"), false);
        assert_eq!(waiting(&owner), 0, "the question that ran out is forgotten, and a late answer to it is dropped");
    }

    /// Whatever a client says first that the broker cannot use, it is told so before the connection
    /// is closed. The version comes first: a client of another protocol version may say hello in ways this version cannot read.
    #[test]
    fn a_first_message_the_broker_cannot_use_is_answered_before_the_connection_closes() {
        let world = world(FakeEngine::new());
        let error = |kind: &str, text: &str| vec![ServerMessage::Event(Event::Error { kind: kind.into(), text: text.into() })];
        let other_version = error(kinds::PROTOCOL, "This lunport speaks protocol 2 and the Lunport that is running speaks 1. Quit Lunport and open it again.");
        let unreadable = error(kinds::PROTOCOL, "Lunport could not read the first message.");
        let not_hello = error(kinds::PROTOCOL, "The first message must be hello.");
        let not_open_shell = error(kinds::PROTOCOL, "Lunport expected open_shell.");
        let hello = br#"{"type":"hello","client":"connect","version":1}"#;
        // What the client writes, as frames (type, payload), and what it must be told.
        let cases: Vec<(&str, Vec<(u8, &[u8])>, Vec<ServerMessage>)> = vec![
            ("a client kind this version does not know, of another version", vec![(CONTROL, br#"{"type":"hello","client":"agent","version":2}"#)], other_version.clone()),
            ("an mcp client of an unsupported version", vec![(CONTROL, br#"{"type":"hello","client":"mcp","version":3}"#)], error(kinds::PROTOCOL, "This lunport speaks protocol 3 and the Lunport that is running speaks 1. Quit Lunport and open it again.")),
            ("a hello without a version", vec![(CONTROL, br#"{"type":"hello","client":"connect"}"#)], unreadable.clone()),
            ("text that is not JSON", vec![(CONTROL, b"hello?")], unreadable.clone()),
            ("a frame of a type there is not", vec![(3, b"x")], unreadable.clone()),
            ("keystrokes before anything else", vec![(DATA, b"typed ahead")], not_hello.clone()),
            ("a message that is not hello", vec![(CONTROL, br#"{"type":"close"}"#)], not_hello.clone()),
            ("keystrokes where open_shell was due", vec![(CONTROL, hello), (DATA, b"typed ahead")], not_open_shell.clone()),
            ("an open_shell that cannot be read", vec![(CONTROL, hello), (CONTROL, br#"{"type":"open_shell"}"#)], not_open_shell.clone()),
        ];
        for (what, frames, told) in cases {
            let mut client = Client::connect(&world.sock);
            for (kind, payload) in frames {
                write_frame(&mut client.stream, kind, payload).unwrap();
            }
            assert_eq!(client.rest().1, told, "{what}");
        }
        assert!(world.engine.events().is_empty(), "nothing was connected");
    }

    /// A connection is one of the 64 the server takes and costs a thread; one that says nothing, or
    /// says hello and then nothing, is closed after the time `hello` and `open_shell` are given, not kept for ever.
    #[test]
    fn a_connection_that_does_not_say_hello_and_then_open_shell_in_time_is_closed() {
        let world = world_waiting(Duration::from_millis(300));
        let silent_from = |client: &mut Client| {
            client.stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let started = Instant::now();
            assert!(client.next().is_none(), "closed by the broker, not still open");
            started.elapsed()
        };
        let mut nothing = Client::connect(&world.sock);
        assert!(silent_from(&mut nothing) < Duration::from_secs(3));
        let mut only_hello = Client::connect(&world.sock);
        only_hello.hello();
        assert!(silent_from(&mut only_hello) < Duration::from_secs(3));
        // The bound is for the two first messages: a client that makes them is not on the clock any more.
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        std::thread::sleep(Duration::from_millis(900));
        let control = Arc::clone(&locked(&world.broker.table).entries[&1].conn.control);
        assert!(world.broker.has_sessions() && !control.is_gone(), "an idle session is not given up on after the time hello is given");
    }

    /// The client leaves while the engine is still connecting, which cannot be interrupted. When the
    /// connect gets through, its session is closed, and no shell is opened on the server for nobody.
    #[test]
    fn a_client_that_leaves_while_the_engine_connects_gets_no_shell_opened_for_it() {
        let world = world_gated(FakeEngine::new(), pinned_web(), Arc::new(FakeConfirmer::default()), saved_password(), |gated| gated.holding_connects());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        crate::ssh::testing::eventually("the connect to be going on", 5, || world.gates.connect.entered() == 1);
        let cancel = locked(&world.broker.table).entries[&1].conn.cancel.clone();
        drop(client);
        crate::ssh::testing::eventually("the broker to see that the client has gone", 5, || cancel.is_cancelled());
        world.gates.connect.release();
        crate::ssh::testing::eventually("the session to be forgotten", 10, || !world.broker.has_sessions());
        assert_eq!(world.engine.events(), [FakeEvent::Connect { aliases: vec!["web".into()] }, FakeEvent::Closed], "connected, closed at once, and no shell opened");
    }

    /// An engine whose connect panics.
    struct PanickingEngine;

    impl SshEngine for PanickingEngine {
        fn connect(&self, _target: &Target, _host_keys: &dyn HostKeyPolicy, _auth: &dyn AuthSource) -> Result<Box<dyn Session>, ConnectError> {
            panic!("the engine panicked (this panic is the test)");
        }
    }

    /// A panic on the session's thread must not leave the session in the table, with its client
    /// connected to nothing for ever.
    #[test]
    fn a_panic_on_the_sessions_thread_still_forgets_the_session_and_hangs_up() {
        let broker = Broker::new(Arc::new(PanickingEngine), Arc::new(pinned_web()), Arc::new(FakeKeys::new()), Arc::new(saved_password()), Arc::new(FakeConfirmer::default()));
        let dir = tempfile::Builder::new().prefix("sb").tempdir_in("/tmp").unwrap();
        crate::ipc::server::listen_unix(&dir.path().join("ipc"), broker.handler()).unwrap();
        let mut client = Client::connect(&dir.path().join("ipc").join("sock"));
        client.stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        client.open("web");
        assert!(client.next().is_none(), "the connection is closed");
        crate::ssh::testing::eventually("the session to be forgotten", 5, || !broker.has_sessions());
    }

    /// A session that could not be started, as when the thread for it cannot be made, is an error and
    /// an exit without a status, like every other session that could not be opened. A client that is told only the error
    /// waits for the exit.
    #[test]
    fn a_session_that_could_not_be_started_is_an_error_and_an_exit_without_a_status() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        could_not_open(&FrameLink::new(theirs), kinds::CONNECT, "Lunport could not start the session.");
        let mut told = Vec::new();
        while let Some(Frame::Control(payload)) = read_frame(&mut ours).unwrap() {
            told.push(decode::<ServerMessage>(&payload).unwrap());
            if told.len() == 2 {
                break;
            }
        }
        assert_eq!(told, [ServerMessage::Event(Event::Error { kind: kinds::CONNECT.into(), text: "Lunport could not start the session.".into() }), no_status()]);
    }

    /// Texts a server chose can be larger than a frame (1 MiB): the text of a failure to connect, of a shell that cannot be opened and of a
    /// lost connection reaches the client cut to a sentence, with the exit after it. Left whole, the event does not fit in a frame and is
    /// not written, and the client learns that the session exited and not why.
    #[test]
    fn a_reason_larger_than_a_frame_still_reaches_the_client_cut_to_a_sentence() {
        let web = Hop::new("id-web", "web", "web.example.com", 22, "deploy", AuthMethod::Password);
        let huge = "x".repeat(2 * MAX_FRAME);
        let lost = DisconnectReason { hop: web.reference(), kind: DisconnectKind::Other, detail: huge.clone() };
        let engines = [
            ("a connect that fails", FakeEngine::new().failing_with(ConnectError::Protocol { hop: web.reference(), text: huge.clone() }), Some(kinds::CONNECT)),
            ("a shell that cannot be opened", FakeEngine::new().with_shell_error(SessionError::Channel(huge.clone())), Some(kinds::SHELL)),
            ("a connection that was lost", FakeEngine::new().disconnecting_with(lost), None),
        ];
        for (what, engine, kind) in engines {
            let world = world(engine);
            let mut client = Client::connect(&world.sock);
            client.open("web");
            let (_, messages) = client.rest();
            assert_eq!(messages.len(), 2, "{what}: the reason and the exit, and not the exit alone: {messages:?}");
            let (message_kind, text) = match &messages[0] {
                ServerMessage::Event(Event::Error { kind, text }) => (Some(kind.as_str()), text),
                ServerMessage::Event(Event::Disconnected { reason }) => (None, reason),
                other => panic!("{what}: expected a reason first, got {other:?}"),
            };
            assert_eq!(message_kind, kind, "{what}");
            assert!(text.ends_with("xxx…") && text.chars().count() == 513, "{what}: {} characters, ending in {:?}", text.chars().count(), &text[text.len().saturating_sub(8)..]);
            assert_eq!(messages[1], no_status(), "{what}");
        }
    }

    /// The app waits `QUIT_WAIT` in `end_all` when it quits: a shell that has not printed yet is closed (and its client told why) only
    /// once the settle time since it opened is over, so the wait has to be longer than that, with room for what comes after it.
    #[test]
    fn the_quit_wait_outlasts_the_settle_time_of_a_shell_that_has_not_printed() {
        assert_eq!(QUIT_WAIT, SETTLE + Duration::from_secs(2));
        let world = world(FakeEngine::new());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        let started = Instant::now();
        world.broker.end_all(QUIT_WAIT);
        assert!(started.elapsed() < QUIT_WAIT, "everything was over before the wait: {:?}", started.elapsed());
        assert!(started.elapsed() > Duration::from_secs(1), "(the shell had printed nothing, so it was kept open for the settle time: {:?})", started.elapsed());
        assert_eq!(client.ready_now(), told_quit(), "told by the time end_all returned");
        assert_eq!(world.engine.events().last(), Some(&FakeEvent::Closed));
    }

    /// A shell that is still being opened when the app quits cannot be hurried: the engine's call cannot be interrupted. `end_all` gives
    /// up when its time is over, and the client has not been told by then (the app exits, and its terminal says the connection ended).
    /// Were the process to go on, the client would hear why once the engine is through.
    #[test]
    fn end_all_gives_up_on_a_shell_that_is_still_being_opened_when_its_time_is_over() {
        let world = world_gated(FakeEngine::new().with_shell_output(b"$ "), pinned_web(), Arc::new(FakeConfirmer::default()), saved_password(), |gated| gated.holding_shells());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        crate::ssh::testing::eventually("the shell to be being opened", 5, || world.gates.shell.entered() == 1);
        let started = Instant::now();
        world.broker.end_all(Duration::from_millis(300));
        assert!(started.elapsed() >= Duration::from_millis(300) && started.elapsed() < Duration::from_secs(3), "gave up when its time was over: {:?}", started.elapsed());
        assert!(world.broker.has_sessions(), "the session is still there");
        assert_eq!(client.ready_now(), (Vec::new(), false), "and its client has been told nothing");
        world.gates.shell.release();
        assert_eq!(client.rest(), (Vec::new(), vec![quit_sentence(), no_status()]));
    }

    /// The thread for a session cannot be made. Its client is told so, unless the app quit
    /// meanwhile: `end_all` tells it that (and closes the connection), and a client is not told both.
    #[test]
    fn a_session_whose_thread_could_not_be_made_is_told_so_unless_the_app_is_quitting() {
        let world = world(FakeEngine::new());
        let query = HostQuery::Alias("web".into());

        let (conn, mut client) = conn_on_a_socket_pair(1);
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert!(world.broker.enter(&conn, &query, None));
        world.broker.could_not_start(&conn);
        assert!(!world.broker.has_sessions());
        drop(conn);
        assert_eq!(
            written_to(&mut client),
            [ServerMessage::Event(Event::Error { kind: kinds::CONNECT.into(), text: "Lunport could not start the session.".into() }), no_status()]
        );

        let (conn, mut client) = conn_on_a_socket_pair(2);
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert!(world.broker.enter(&conn, &query, None));
        // The telling by `end_all` waits for the connection, which is busy: the entry is marked, and still there.
        let busy = locked(&conn.link.writer);
        world.broker.end_all(Duration::ZERO);
        let starting = {
            let (broker, conn) = (Arc::clone(&world.broker), conn.clone());
            std::thread::spawn(move || broker.could_not_start(&conn))
        };
        crate::ssh::testing::eventually("it to tell the client nothing, and so have nothing to wait for", 5, || starting.is_finished());
        assert!(world.broker.has_sessions(), "and the entry is left to the telling, which removes it");
        drop(busy);
        starting.join().unwrap();
        crate::ssh::testing::eventually("the entry to leave once its client was told", 5, || !world.broker.has_sessions());
        drop(conn);
        assert_eq!(written_to(&mut client), [quit_sentence(), no_status()], "told that the app quit, and not that the session could not be started as well");
    }

    /// A server's keyboard-interactive prompt too large for a frame cannot be shown, and nobody
    /// cancelled it: the login ends, and the client is told what happened, and not that the prompt was cancelled.
    #[test]
    fn a_prompt_too_large_to_send_ends_the_login_as_one_that_could_not_be_shown() {
        let directory = FakeDirectory::new().with_host("web", AuthMethod::Interactive).with_pin("web", default_server_key());
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::interactive(&"x".repeat(MAX_FRAME), "answer")));
        let world = world_with(engine, directory, Arc::new(FakeConfirmer::default()), MemKeychain::default());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(
            client.rest().1,
            [
                ServerMessage::Event(Event::Error { kind: kinds::AUTH.into(), text: "Authentication for web was abandoned (the prompt could not be shown).".into() }),
                no_status(),
            ]
        );
        // A prompt that was cancelled, by the person, still reads so.
        let world = world_with(
            FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::interactive("Password: ", "answer"))),
            FakeDirectory::new().with_host("web", AuthMethod::Interactive).with_pin("web", default_server_key()),
            Arc::new(FakeConfirmer::default()),
            MemKeychain::default(),
        );
        let mut client = Client::connect(&world.sock);
        client.open("web");
        let ServerMessage::Question(question) = client.next_message() else { panic!("expected the prompt") };
        client.answer(&question.question_id, None);
        assert_eq!(
            client.rest().1,
            [
                ServerMessage::Event(Event::Error { kind: kinds::AUTH.into(), text: "Authentication for web was abandoned (the prompt was cancelled).".into() }),
                no_status(),
            ]
        );
    }

    /// Who asked for a session is worked out once, when the connection is accepted, from the pid of the
    /// peer: its process chain without Lunport's own executable. A client of this test is this process.
    #[test]
    fn a_session_records_who_asked_for_it_from_the_pid_of_the_peer() {
        let world = world(FakeEngine::new());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        let recorded = world.broker.sessions()[0].requested_by.clone();
        assert_eq!(recorded, requester_of(Some(std::process::id())), "the chain of the pid the server saw on the other end, which is ours");
        if let Some(chain) = recorded {
            let own = std::env::current_exe().unwrap();
            let own_name = own.file_name().unwrap().to_string_lossy().to_string();
            assert!(!chain.is_empty() && chain.iter().all(|name| !own_name.starts_with(name.as_str()) && !name.starts_with(own_name.as_str())), "this test's own executable is not in {chain:?}");
        }
        assert_eq!(requester_of(None), None, "a peer whose pid is not known is not guessed");
        assert_eq!(requester_of(Some(u32::MAX)), None, "nor one whose process cannot be read");
    }

    /// A client whose host key waits in the app's window when the app quits: the window is told its question is withdrawn, and the client
    /// is told why, like one at a question of its own.
    #[test]
    fn a_client_waiting_for_the_host_key_window_is_told_why_and_the_window_is_released_when_the_app_quits() {
        let confirmer = Arc::new(WaitingConfirmer::default());
        let world = world_with(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password), Arc::clone(&confirmer) as Arc<dyn HostKeyConfirmer>, MemKeychain::default());
        let mut client = Client::connect(&world.sock);
        client.open("web");
        let ServerMessage::Question(question) = client.next_message() else { panic!("expected the password question") };
        client.answer(&question.question_id, Some("typed"));
        let ServerMessage::Question(notice) = client.next_message() else { panic!("expected the notice about the window") };
        assert_eq!(notice.kind, QuestionKind::HostKeyNotice);
        crate::ssh::testing::eventually("the window to be asked", 5, || *locked(&confirmer.asked) == 1);
        assert!(world.broker.has_sessions(), "a client waiting for the window has a session");
        world.broker.end_all(Duration::from_secs(5));
        assert_eq!(client.rest().1, [quit_sentence(), no_status()]);
        // The window is released by the session's own thread, which `end_all` does not wait for.
        crate::ssh::testing::eventually("the window to be told its question is withdrawn", 5, || *locked(&confirmer.withdrawn));
        assert!(world.engine.events().is_empty(), "nothing was connected");
    }

    /// The app quits under a real shell on a scratch OpenSSH: the shell is closed once it has printed its prompt, the client is told why
    /// (it did not hear of a lost connection or an exit status), and the session is gone.
    #[test]
    fn quitting_ends_a_real_shell_on_a_scratch_sshd_and_tells_the_client_why() {
        let Some(tools) = crate::ssh::testing::harness::tools() else { return };
        let server = crate::ssh::testing::fixture::Server::start(&tools, &[crate::ssh::testing::fixture::SH_SHELL]);
        let directory = Arc::new(FakeDirectory::new().with_hop(server.hop_with("lab", server.sshd.port, AuthMethod::Key { key_id: "k1".into() })));
        let broker = Broker::new(
            Arc::new(crate::ssh::russh_engine::RusshEngine::new()),
            Arc::clone(&directory) as Arc<dyn HostDirectory>,
            Arc::new(FakeKeys::new().with_key("k1", "lab key", &server.key.private_text)),
            Arc::new(MemKeychain::default()),
            Arc::new(FakeConfirmer::deciding(vec![Decision::Trust])),
        );
        let dir = tempfile::Builder::new().prefix("sb").tempdir_in("/tmp").unwrap();
        crate::ipc::server::listen_unix(&dir.path().join("ipc"), broker.handler()).unwrap();
        let mut client = Client::connect(&dir.path().join("ipc").join("sock"));
        client.open("lab");
        assert!(matches!(client.next_message(), ServerMessage::Question(Question { kind: QuestionKind::HostKeyNotice, .. })));
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        let mut seen = Vec::new();
        while !String::from_utf8_lossy(&seen).contains("$ ") {
            match client.next() {
                Some(Got::Data(bytes)) => seen.extend(bytes),
                other => panic!("waiting for the prompt, got {other:?} after {:?}", String::from_utf8_lossy(&seen)),
            }
        }
        broker.end_all(Duration::from_secs(10));
        assert_eq!(
            client.rest().1,
            [ServerMessage::Event(Event::Disconnected { reason: "Lunport quit, so the connection to lab was closed.".into() }), no_status()]
        );
        assert!(!broker.has_sessions());
    }
}

/// The broker on a named pipe: what the socket tests above show on macOS and Linux, through `ipc::pipe_windows`. A pipe
/// has no `shutdown`: a hang-up is a flag and a cancel, and the client reads the end of the pipe once the broker's last handle on it is
/// closed, after everything that was written before.
#[cfg(all(test, windows))]
mod windows_tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::ipc::pipe_windows::{self, PipeStream};
    use crate::ipc::server::Started;
    use crate::session::protocol::PtyRequest;
    use crate::session::testing::{FakeConfirmer, FakeDirectory, FakeKeys};
    use crate::ssh::fake::{default_server_key, FakeEngine, FakeEvent, FakeLogin, FakeMethods, FakeShell};
    use crate::ssh::{AuthMethod, Exit};
    use crate::sync::testkit::MemKeychain;

    /// How long a client waits for the broker to say something before the test fails, instead of hanging.
    const GUARD: Duration = Duration::from_secs(15);

    /// What the client received.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Got {
        Message(ServerMessage),
        Data(Vec<u8>),
    }

    /// A client of the broker, speaking the protocol over the pipe as `lunport connect` does.
    struct Client {
        stream: PipeStream,
    }

    impl Client {
        fn connect(pipe: &str) -> Client {
            Client { stream: pipe_windows::connect(pipe, Duration::from_secs(5)).expect("the broker listens") }
        }

        fn send(&mut self, message: &ClientMessage) {
            write_control(&mut self.stream, message).expect("the broker reads");
        }

        fn hello(&mut self) {
            self.send(&ClientMessage::Hello { client: ClientKind::Connect, version: PROTOCOL_VERSION, client_info: None });
        }

        fn open(&mut self, alias: &str) {
            self.hello();
            self.send(&ClientMessage::OpenShell { host: HostQuery::Alias(alias.into()), pty: PtyRequest { cols: 80, rows: 24, term: "xterm-256color".into() }, report_link: false });
        }

        fn type_text(&mut self, text: &str) {
            write_data(&mut self.stream, text.as_bytes()).unwrap();
        }

        /// The next thing the broker sent; `None` at the end of the pipe. The client's own stream is hung up when the broker says nothing
        /// for `GUARD`: that is a failure, not the end.
        fn next(&mut self) -> Option<Got> {
            self.stream.hang_up_after(Some(GUARD)).unwrap();
            let frame = read_frame(&mut self.stream);
            assert!(!self.stream.is_hung_up(), "the broker said nothing for {GUARD:?}");
            self.stream.hang_up_after(None).unwrap();
            match frame.expect("a frame or the end") {
                None => None,
                Some(Frame::Control(payload)) => Some(Got::Message(decode::<ServerMessage>(&payload).expect("a server message"))),
                Some(Frame::Data(bytes)) => Some(Got::Data(bytes.to_vec())),
            }
        }

        fn next_message(&mut self) -> ServerMessage {
            loop {
                match self.next() {
                    Some(Got::Message(message)) => return message,
                    Some(Got::Data(_)) => continue,
                    None => panic!("the broker ended the pipe"),
                }
            }
        }

        /// Everything until the end of the pipe: the output, and the messages.
        fn rest(&mut self) -> (Vec<u8>, Vec<ServerMessage>) {
            let (mut output, mut messages) = (Vec::new(), Vec::new());
            while let Some(got) = self.next() {
                match got {
                    Got::Data(bytes) => output.extend(bytes),
                    Got::Message(message) => messages.push(message),
                }
            }
            (output, messages)
        }
    }

    struct World {
        broker: Arc<Broker>,
        engine: Arc<FakeEngine>,
        pipe: String,
        /// Holds the listener's lock.
        _dir: tempfile::TempDir,
    }

    /// A broker over `engine`, `directory` and `keychain`, listening on a pipe of its own (the tests run at once, in one process), that
    /// gives a new connection `hello_wait` for its first two messages.
    fn world_from(engine: FakeEngine, directory: FakeDirectory, keychain: MemKeychain, hello_wait: Duration) -> World {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let engine = Arc::new(engine);
        let broker = Broker::with_hello_wait(
            Arc::clone(&engine) as Arc<dyn SshEngine>,
            Arc::new(directory),
            Arc::new(FakeKeys::new()),
            Arc::new(keychain),
            Arc::new(FakeConfirmer::default()),
            hello_wait,
        );
        let dir = tempfile::tempdir().unwrap();
        let pipe = format!("lunport-broker-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst));
        assert_eq!(pipe_windows::listen(&dir.path().join("ipc"), &pipe, "lunport-session", broker.handler()).unwrap(), Started::Running);
        World { broker, engine, pipe, _dir: dir }
    }

    /// `web` is pinned and its password is saved: it connects without a question.
    fn world(engine: FakeEngine) -> World {
        world_from(engine, pinned_web(), saved_password(), HELLO_WAIT)
    }

    fn pinned_web() -> FakeDirectory {
        FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", default_server_key())
    }

    fn saved_password() -> MemKeychain {
        let keychain = MemKeychain::default();
        keychain.set("host:id-web", "saved").unwrap();
        keychain
    }

    fn remote(world: &World) -> FakeShell {
        crate::ssh::testing::eventually("the shell to open", 10, || !world.engine.shells().is_empty());
        world.engine.shells().remove(0)
    }

    fn no_status() -> ServerMessage {
        ServerMessage::Exited { code: None, signal: None }
    }

    fn quit_sentence() -> ServerMessage {
        ServerMessage::Event(Event::Disconnected { reason: "Lunport quit, so the connection to web was closed.".into() })
    }

    /// A whole session over the pipe. The broker reads its client on one thread while the session writes to it from
    /// another, and the last frame, `exited`, is read before the end of the pipe.
    #[test]
    fn a_session_served_on_a_pipe_ends_with_exited_then_the_end_of_the_pipe() {
        let world = world(FakeEngine::new());
        let mut client = Client::connect(&world.pipe);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        client.type_text("ls\r");
        let shell = remote(&world);
        shell.print(b"file.txt\r\n");
        crate::ssh::testing::eventually("the input to reach the shell", 5, || world.engine.events().contains(&FakeEvent::ShellInput(b"ls\r".to_vec())));
        shell.end(Exit::Code(5));
        let (output, messages) = client.rest();
        assert_eq!(output, b"file.txt\r\n");
        assert_eq!(messages, [ServerMessage::Exited { code: Some(5), signal: None }], "exited, and then the end of the pipe");
        crate::ssh::testing::eventually("the session to be closed and forgotten", 5, || world.broker.sessions().is_empty());
        assert_eq!(world.engine.events().last(), Some(&FakeEvent::Closed));
    }

    /// A pipe has no read timeout. A connection that does not say hello, or says hello and then nothing, is hung up when
    /// the time for its first messages is over (300 ms here, 10 s in the app), and its client reads the end of the pipe; one that sent
    /// both in time is off the clock. The time is for each of the two messages, so `open_shell` has all of it
    /// again from the `hello`, however late that came.
    #[test]
    fn a_client_that_says_nothing_is_hung_up_after_the_deadline() {
        let world = world_from(FakeEngine::new(), pinned_web(), saved_password(), Duration::from_millis(300));
        let ended_after = |client: &mut Client| {
            let started = Instant::now();
            assert_eq!(client.next(), None, "the broker ended the pipe");
            started.elapsed()
        };
        let mut nothing = Client::connect(&world.pipe);
        let waited = ended_after(&mut nothing);
        assert!(waited >= Duration::from_millis(200) && waited < Duration::from_secs(3), "{waited:?}");
        let mut only_hello = Client::connect(&world.pipe);
        only_hello.hello();
        assert!(ended_after(&mut only_hello) < Duration::from_secs(3));
        let mut client = Client::connect(&world.pipe);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        std::thread::sleep(Duration::from_millis(900));
        assert!(world.broker.has_sessions(), "an idle session is not hung up when the time for the first messages is over");
        client.type_text("ok");
        crate::ssh::testing::eventually("input after that time to reach the shell", 5, || world.engine.events().contains(&FakeEvent::ShellInput(b"ok".to_vec())));
        // A hello 300 ms into a time of 1 s: the end comes 1 s after the hello, not 1 s after the connect (700 ms after the hello).
        let world = world_from(FakeEngine::new(), pinned_web(), saved_password(), Duration::from_secs(1));
        let mut late_hello = Client::connect(&world.pipe);
        std::thread::sleep(Duration::from_millis(300));
        late_hello.hello();
        let after_hello = ended_after(&mut late_hello);
        assert!(after_hello >= Duration::from_millis(850) && after_hello < Duration::from_secs(4), "ended {after_hello:?} after the hello");
    }

    /// The app quits under an open session. Its client reads why and `exited`, and then the end of the pipe.
    #[test]
    fn quitting_tells_a_connected_client_and_ends_its_pipe() {
        let world = world(FakeEngine::new());
        let mut client = Client::connect(&world.pipe);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        remote(&world).print(b"$ ");
        world.broker.end_all(Duration::from_secs(10));
        assert!(!world.broker.has_sessions());
        assert_eq!(client.rest().1, [quit_sentence(), no_status()], "why, and exited, and then the end of the pipe");
    }

    /// The same for a client at a question (here the password): `end_all` tells it on a thread of its own and hangs it up, which wakes the
    /// broker's read of it; its pipe ends once the session's threads are through.
    #[test]
    fn quitting_tells_a_client_at_a_question_and_ends_its_pipe() {
        let directory = FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-plain".into() }).with_pin("web", default_server_key());
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let world = world_from(engine, directory, MemKeychain::default(), HELLO_WAIT);
        let mut client = Client::connect(&world.pipe);
        client.open("web");
        let ServerMessage::Question(question) = client.next_message() else { panic!("expected the password question") };
        assert_eq!(question.kind, QuestionKind::Password);
        world.broker.end_all(Duration::from_secs(5));
        assert_eq!(client.rest().1, [quit_sentence(), no_status()]);
        crate::ssh::testing::eventually("the session to be forgotten", 5, || !world.broker.has_sessions());
        assert!(world.engine.events().is_empty(), "nothing was connected");
    }

    /// The terminal was closed: the broker reads the end of the pipe and closes the session.
    #[test]
    fn when_the_client_goes_away_its_session_is_closed() {
        let world = world(FakeEngine::new());
        let mut client = Client::connect(&world.pipe);
        client.open("web");
        assert_eq!(client.next_message(), ServerMessage::Opened { session_id: "1".into() });
        remote(&world).print(b"$ ");
        drop(client);
        crate::ssh::testing::eventually("the session to be closed", 10, || world.engine.events().contains(&FakeEvent::Closed));
        crate::ssh::testing::eventually("and forgotten", 5, || !world.broker.has_sessions());
    }
}
