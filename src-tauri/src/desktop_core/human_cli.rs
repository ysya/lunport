//! The clients of the native desktop's endpoint, served by its Records owner: the human CLI's terminals and the MCP adapter's calls.
use super::{
    terminal::{Approvals, Interaction, Prompt},
    DesktopCore,
};
use crate::ipc::server::{Handler, Started, Stream};
use super::cli_admission::{Caller, CliAdmission};
use crate::session::broker::{Broker, QUIT_WAIT};
use crate::session::connect_window::{ConnectHub, ConnectSurface, CONNECT_TIMEOUT};
pub use crate::session::connect_window::{ConnectAnswer, ConnectRequest};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

pub(crate) const ACTIVATE_FRAME: &[u8] = br#"{"type":"activate_desktop","version":1}"#;
pub(crate) const ACTIVATED: &[u8; 2] = b"OK";

pub enum Event {
    Activate,
    Disconnected(u64),
    Prompt(u64, Option<Prompt>),
    /// What a terminal outside the app waits to be allowed, or `None` once nothing of that client waits.
    Admission(u64, Option<ConnectRequest>),
    /// The AI requests that wait for the person changed.
    Requests,
    /// An AI client's request saved a host, perhaps with AI access of its own: what the library shows of its hosts may have
    /// changed after the library itself did.
    HostSaved,
}

struct Client {
    approvals: Approvals,
    broker: Arc<Broker>,
    /// What the client's terminal waits to be allowed.
    admission: Arc<ConnectHub>,
}

/// Tells the desktop what a client's terminal waits to be allowed: a client asks for one session, so at most one thing waits.
struct AdmissionWindow {
    client: u64,
    notify: Arc<dyn Fn(Event) + Send + Sync>,
}

impl ConnectSurface for AdmissionWindow {
    fn changed(&self, pending: &[ConnectRequest]) {
        (self.notify)(Event::Admission(self.client, pending.first().cloned()));
    }
}

#[derive(Default)]
struct State {
    closing: bool,
    clients: BTreeMap<u64, Client>,
    /// What an AI client started that outlives its request (a tunnel, a database port): its questions still reach a window.
    askers: BTreeMap<u64, Approvals>,
}

#[derive(Default)]
pub struct Clients {
    state: Mutex<State>,
    next: AtomicU64,
}

fn same_image(pid: u32, executable: &Path) -> bool {
    crate::ipc::peer::image_of(pid)
        .and_then(|path| path.canonicalize().ok())
        .is_some_and(|image| image == executable)
}

impl DesktopCore {
    pub fn serve_human_cli(
        self: &Arc<Self>,
        notify: Arc<dyn Fn(Event) + Send + Sync>,
    ) -> Result<Arc<Clients>, String> {
        let root = crate::fsutil::app_data_root().map_err(|e| e.to_string())?;
        self.listen_in(&crate::session::ipc_dir(&root), notify)
    }

    fn listen_in(
        self: &Arc<Self>,
        directory: &Path,
        notify: Arc<dyn Fn(Event) + Send + Sync>,
    ) -> Result<Arc<Clients>, String> {
        self.listen_with(directory, notify, Arc::new(super::cli_admission::caller_of))
    }

    /// `caller` reads who runs the client whose process it is given.
    fn listen_with(
        self: &Arc<Self>,
        directory: &Path,
        notify: Arc<dyn Fn(Event) + Send + Sync>,
        caller: Arc<dyn Fn(u32) -> Caller + Send + Sync>,
    ) -> Result<Arc<Clients>, String> {
        let image = std::env::current_exe()
            .and_then(|p| p.canonicalize())
            .map_err(|e| e.to_string())?;
        let clients = Arc::new(Clients::default());
        let active = clients.clone();
        let core = self.clone();
        let handler: Handler = Arc::new(move |stream, pid| {
            let Some(pid) = pid.filter(|pid| same_image(*pid, &image)) else {
                return;
            };
            active.serve(&core, stream, pid, notify.clone(), caller.clone());
        });
        match crate::session::app::listen_on(directory, handler).map_err(|e| e.to_string())? {
            Started::Running => {
                self.serving
                    .store(true, std::sync::atomic::Ordering::Release);
                Ok(clients)
            }
            Started::OtherInstance => {
                Err("Another Lunport is serving terminal clients in this profile.".into())
            }
        }
    }
}

impl Clients {
    fn serve(
        self: &Arc<Self>,
        core: &Arc<DesktopCore>,
        stream: Stream,
        pid: u32,
        notify: Arc<dyn Fn(Event) + Send + Sync>,
        caller: Arc<dyn Fn(u32) -> Caller + Send + Sync>,
    ) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let changes = notify.clone();
        let (approvals, interaction) = Interaction::new(
            "cli",
            Arc::new(move |prompt| changes(Event::Prompt(id, prompt))),
        );
        let broker = core.human_broker(&interaction, None);
        // An MCP call is answered under the profile's AI policy; without it the endpoint says that MCP is unavailable.
        if let Ok(host) = super::ai::AiHost::new(core, &interaction, self, &notify) {
            broker.set_mcp_handler(host.handler());
        }
        broker.set_authentication_owner(Arc::new(move |_, cancel| {
            Arc::new(interaction.owner(cancel))
        }));
        // Whoever runs the client is Lunport's own executable and nothing more: the person says whether its terminal may connect.
        let admission = Arc::new(ConnectHub::default());
        broker.set_admission(Arc::new(CliAdmission {
            admissions: core.admissions.clone(),
            hub: admission.clone(),
            surface: Arc::new(AdmissionWindow { client: id, notify: notify.clone() }),
            caller: Box::new(move || caller(pid)),
            timeout: CONNECT_TIMEOUT,
        }));
        {
            let mut state = self.state.lock().unwrap();
            if state.closing {
                return;
            }
            state.clients.insert(
                id,
                Client {
                    approvals,
                    broker: broker.clone(),
                    admission,
                },
            );
        }
        broker.serve_human_cli(stream, pid, &|| notify(Event::Activate));
        self.state.lock().unwrap().clients.remove(&id);
        notify(Event::Disconnected(id));
    }

    pub fn answer(&self, id: u64, prompt: &Prompt, value: Option<String>) -> Result<(), String> {
        let approvals = {
            let state = self.state.lock().unwrap();
            state
                .clients
                .get(&id)
                .map(|c| c.approvals.clone())
                .or_else(|| state.askers.get(&id).cloned())
                .ok_or("The client has disconnected.")?
        };
        approvals.answer(prompt, value)
    }

    /// The person's answer to what the terminal of client `id` waits for.
    pub fn answer_admission(&self, id: u64, request: &str, answer: ConnectAnswer) -> Result<(), String> {
        let admission = {
            let state = self.state.lock().unwrap();
            state.clients.get(&id).map(|client| client.admission.clone()).ok_or("The client has disconnected.")?
        };
        admission.resolve(request, answer).map_err(|e| e.to_string())
    }

    /// A window of its own for the questions of something that outlives the request that started it.
    pub(super) fn background(
        &self,
        kind: &str,
        notify: &Arc<dyn Fn(Event) + Send + Sync>,
    ) -> (u64, (Approvals, Interaction)) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let changes = notify.clone();
        let (approvals, interaction) = Interaction::new(
            kind,
            Arc::new(move |prompt| changes(Event::Prompt(id, prompt))),
        );
        self.state
            .lock()
            .unwrap()
            .askers
            .insert(id, approvals.clone());
        (id, (approvals, interaction))
    }

    pub(super) fn forget(&self, id: u64, notify: &Arc<dyn Fn(Event) + Send + Sync>) {
        self.state.lock().unwrap().askers.remove(&id);
        notify(Event::Disconnected(id));
    }

    pub fn active(&self) -> bool {
        !self.state.lock().unwrap().clients.is_empty()
    }

    pub fn quit(&self) {
        let brokers: Vec<_> = {
            let mut state = self.state.lock().unwrap();
            state.closing = true;
            state.clients.values().map(|c| c.broker.clone()).collect()
        };
        std::thread::scope(|threads| {
            for broker in brokers {
                threads.spawn(move || broker.end_all(QUIT_WAIT));
            }
        });
    }
}

pub fn another_owner(reason: &str) -> bool {
    reason == crate::sync::engine::ANOTHER_ENGINE_MESSAGE
}

/// Only a foreground launch asks an existing native owner to raise Connections.
pub fn activate_existing() -> Result<(), String> {
    #[cfg(unix)]
    let stream = {
        let root = crate::fsutil::app_data_root().map_err(|e| e.to_string())?;
        Stream::connect(crate::session::socket_path(&root)).map_err(|e| e.to_string())?
    };
    #[cfg(windows)]
    let stream = crate::ipc::pipe_windows::connect(
        &crate::session::pipe_name().map_err(|e| e.to_string())?,
        Duration::from_secs(1),
    )
    .map_err(|e| e.to_string())?;
    activate(stream)
}

fn activate(mut stream: Stream) -> Result<(), String> {
    let executable = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| e.to_string())?;
    let wait = Duration::from_secs(1);
    #[cfg(unix)]
    let peer = {
        stream
            .set_read_timeout(Some(wait))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(wait))
            .map_err(|e| e.to_string())?;
        crate::ipc::server::peer(&stream).ok().flatten()
    };
    #[cfg(windows)]
    let peer = {
        stream
            .hang_up_after(Some(wait))
            .map_err(|e| e.to_string())?;
        stream.server_pid().ok()
    };
    if !peer.is_some_and(|pid| same_image(pid, &executable)) {
        return Err("The running owner belongs to another executable.".into());
    }
    crate::session::protocol::write_frame(
        &mut stream,
        crate::session::protocol::CONTROL,
        ACTIVATE_FRAME,
    )
    .map_err(|e| e.to_string())?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
    if &reply == ACTIVATED {
        Ok(())
    } else {
        Err("The running owner could not raise its window.".into())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::session::protocol::{
        decode, read_frame, write_control, ClientKind, ClientMessage, Event as SessionEvent, Frame,
        HostQuery, PtyRequest, ServerMessage, MCP_PROTOCOL_VERSION, PROTOCOL_VERSION,
    };
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;

    #[test]
    fn a_verified_local_cli_can_raise_the_owner_and_query_its_isolated_records() {
        const CHILD_SOCKET: &str = "LUNPORT_TEST_ACTIVATION_SOCKET";
        if let Some(socket) = std::env::var_os(CHILD_SOCKET) {
            activate(UnixStream::connect(socket).unwrap()).unwrap();
            return;
        }
        let (core, _state) = super::super::sync_ui::isolated_sync_smoke().unwrap();
        let root = tempfile::Builder::new()
            .prefix("lc")
            .tempdir_in("/tmp")
            .unwrap();
        let dir = root.path().join("ipc");
        let (send, events) = mpsc::channel();
        let clients = core
            .listen_in(
                &dir,
                Arc::new(move |e| {
                    let _ = send.send(e);
                }),
            )
            .unwrap();
        let connect = || {
            let stream = UnixStream::connect(dir.join("sock")).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
        };
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("desktop_core::human_cli::tests::a_verified_local_cli")
            .env(CHILD_SOCKET, dir.join("sock"))
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stdout)
        );
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(3)),
            Ok(Event::Activate)
        ));
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(3)),
            Ok(Event::Disconnected(_))
        ));
        assert!(!same_image(std::process::id(), &root.path().join("other")));

        let mut client = connect();
        write_control(
            &mut client,
            &ClientMessage::Hello {
                client: ClientKind::Connect,
                version: PROTOCOL_VERSION,
                client_info: None,
            },
        )
        .unwrap();
        write_control(
            &mut client,
            &ClientMessage::OpenShell {
                host: HostQuery::Id("absent".into()),
                pty: PtyRequest {
                    cols: 80,
                    rows: 24,
                    term: "xterm".into(),
                },
                report_link: false,
            },
        )
        .unwrap();
        let error = |stream: &mut UnixStream| {
            let Some(Frame::Control(payload)) = read_frame(stream).unwrap() else {
                panic!("missing error");
            };
            let ServerMessage::Event(SessionEvent::Error { kind, .. }) = decode(&payload).unwrap()
            else {
                panic!("expected an error");
            };
            kind
        };
        assert_eq!(error(&mut client), crate::session::protocol::kinds::HOST);
        drop(client);
        clients.quit();
    }

    /// A saved host nothing listens on: a connect to it fails at once. Gives its id and port.
    fn unreachable_host(core: &DesktopCore, alias: &str) -> (String, u16) {
        let port = crate::ssh::testing::closed_port();
        core.create_host(&crate::desktop_core::HostDraft { alias: alias.into(), hostname: "127.0.0.1".into(), user: "frank".into(), port }).unwrap();
        let id = core.snapshot().unwrap().hosts.into_iter().find(|host| host.draft.alias == alias).unwrap().id;
        (id, port)
    }

    /// A terminal that asks for a shell on the saved host `alias`.
    fn terminal_asking_for(socket: &Path, alias: &str) -> UnixStream {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write_control(&mut stream, &ClientMessage::Hello { client: ClientKind::Connect, version: PROTOCOL_VERSION, client_info: None }).unwrap();
        let pty = PtyRequest { cols: 80, rows: 24, term: "xterm".into() };
        write_control(&mut stream, &ClientMessage::OpenShell { host: HostQuery::Alias(alias.into()), pty, report_link: false }).unwrap();
        stream
    }

    fn told(stream: &mut UnixStream) -> ServerMessage {
        let Some(Frame::Control(payload)) = read_frame(stream).unwrap() else {
            panic!("the terminal was told nothing");
        };
        decode(&payload).unwrap()
    }

    #[test]
    fn a_terminal_outside_the_app_waits_for_the_person_and_a_refusal_connects_nothing() {
        use crate::session::broker::{ADMISSION_REFUSED, ADMISSION_WAITING};
        let (core, _state) = super::super::sync_ui::isolated_sync_smoke().unwrap();
        let (_, port) = unreachable_host(&core, "web-1");
        let root = tempfile::Builder::new().prefix("lc").tempdir_in("/tmp").unwrap();
        let dir = root.path().join("ipc");
        let (send, events) = mpsc::channel();
        let clients = core.listen_in(&dir, Arc::new(move |event| drop(send.send(event)))).unwrap();
        let mut terminal = terminal_asking_for(&dir.join("sock"), "web-1");
        let (client, request) = loop {
            if let Event::Admission(client, Some(request)) = events.recv_timeout(Duration::from_secs(10)).unwrap() {
                break (client, request);
            }
        };
        assert_eq!((request.alias.as_str(), request.user.as_str(), request.hostname.as_str(), request.port), ("web-1", "frank", "127.0.0.1", port));
        assert!(matches!(told(&mut terminal), ServerMessage::Question(question) if question.text == ADMISSION_WAITING));
        assert!(clients.answer_admission(client + 1, &request.id, ConnectAnswer::Once).is_err(), "another client's answer is not taken");
        clients.answer_admission(client, &request.id, ConnectAnswer::Deny).unwrap();
        let refused = SessionEvent::Error { kind: crate::session::protocol::kinds::REFUSED.into(), text: ADMISSION_REFUSED.into() };
        assert_eq!(told(&mut terminal), ServerMessage::Event(refused));
        let closed = loop {
            match events.recv_timeout(Duration::from_secs(10)).unwrap() {
                Event::Admission(asked, None) if asked == client => break true,
                Event::Disconnected(_) => break false,
                _ => {}
            }
        };
        assert!(closed, "the window is told the question is over before the client is gone");
        assert!(clients.answer_admission(client, &request.id, ConnectAnswer::Once).is_err(), "nothing is left to answer");
        clients.quit();
    }

    #[test]
    fn a_terminal_the_app_opened_connects_without_a_question() {
        let (core, _state) = super::super::sync_ui::isolated_sync_smoke().unwrap();
        let (host, _) = unreachable_host(&core, "web-1");
        let root = tempfile::Builder::new().prefix("lc").tempdir_in("/tmp").unwrap();
        let dir = root.path().join("ipc");
        let (send, events) = mpsc::channel();
        let opened_by_the_app: Arc<dyn Fn(u32) -> Caller + Send + Sync> = Arc::new(|_| Caller { requested_by: vec!["kitty".into()], shell: None, no_tool_between: true });
        let clients = core.listen_with(&dir, Arc::new(move |event| drop(send.send(event))), opened_by_the_app).unwrap();
        core.admissions.launched(&host, std::time::Instant::now());
        let mut terminal = terminal_asking_for(&dir.join("sock"), "web-1");
        let ServerMessage::Event(SessionEvent::Error { kind, .. }) = told(&mut terminal) else {
            panic!("the connect to a port nothing listens on fails, and that is all the terminal is told");
        };
        assert_eq!(kind, crate::session::protocol::kinds::CONNECT, "it went on to connect");
        drop(terminal);
        assert!(std::iter::from_fn(|| events.recv_timeout(Duration::from_secs(5)).ok()).take_while(|event| !matches!(event, Event::Disconnected(_))).all(|event| !matches!(event, Event::Admission(..))), "nobody was asked");

        // The launch is used up: the same terminal is asked about its next connection.
        let mut again = terminal_asking_for(&dir.join("sock"), "web-1");
        let asked = std::iter::from_fn(|| events.recv_timeout(Duration::from_secs(10)).ok()).find_map(|event| match event {
            Event::Admission(client, Some(request)) => Some((client, request)),
            _ => None,
        });
        let (client, request) = asked.expect("the second connection is asked about");
        assert_eq!(request.requested_by, ["kitty"]);
        clients.answer_admission(client, &request.id, ConnectAnswer::Once).unwrap();
        let answers = std::iter::from_fn(|| Some(told(&mut again))).find_map(|message| match message {
            ServerMessage::Event(SessionEvent::Error { kind, .. }) => Some(kind),
            _ => None,
        });
        assert_eq!(answers.as_deref(), Some(crate::session::protocol::kinds::CONNECT), "allowed once, it went on to connect");
        clients.quit();
    }

    #[test]
    fn an_mcp_client_is_served_under_the_saved_policy_and_waits_for_the_person() {
        use crate::session::protocol::{McpClientMessage, McpServerMessage};
        use serde_json::json;
        let (core, _state) = super::super::sync_ui::isolated_sync_smoke().unwrap();
        let root = tempfile::Builder::new()
            .prefix("lc")
            .tempdir_in("/tmp")
            .unwrap();
        let dir = root.path().join("ipc");
        let (send, events) = mpsc::channel();
        let clients = core
            .listen_in(
                &dir,
                Arc::new(move |e| {
                    let _ = send.send(e);
                }),
            )
            .unwrap();
        let socket = dir.join("sock");
        let call = move |method: &str, params: serde_json::Value| {
            let mut stream = UnixStream::connect(&socket).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            write_control(
                &mut stream,
                &ClientMessage::Hello {
                    client: ClientKind::Mcp,
                    version: MCP_PROTOCOL_VERSION,
                    client_info: None,
                },
            )
            .unwrap();
            write_control(
                &mut stream,
                &McpClientMessage::McpCall {
                    method: method.into(),
                    params,
                },
            )
            .unwrap();
            let Some(Frame::Control(payload)) = read_frame(&mut stream).unwrap() else {
                panic!("missing MCP answer");
            };
            let McpServerMessage::McpResult { result, error } = decode(&payload).unwrap();
            result.ok_or_else(|| error.unwrap_or_default())
        };
        assert_eq!(call("mode", json!({})).unwrap()["mode"], "records");
        assert!(call("list_hosts", json!({}))
            .unwrap_err()
            .contains("MCP access is disabled"));
        assert!(!core.ai_status().unwrap().enabled);

        core.set_ai_enabled(true).unwrap();
        let status = core.ai_status().unwrap();
        assert!(status.enabled && status.bridge_active);
        core.create_host(&crate::desktop_core::HostDraft {
            alias: "web-1".into(),
            hostname: "web-1.example.com".into(),
            user: "frank".into(),
            port: 22,
        })
        .unwrap();
        assert_eq!(call("list_hosts", json!({})).unwrap()["hosts"], json!([]));
        let rows = core.ai_access_rows().unwrap();
        let host = rows.hosts.iter().find(|row| row.name == "web-1").unwrap();
        assert!(!host.allowed && !host.inherited);
        let denied = call("list_tmux_sessions", json!({"alias": "web-1"})).unwrap_err();
        assert!(denied.contains("denied by host policy"), "{denied}");
        assert!(core.ai_requests().is_empty());
        core.set_ai_host_allowed(&host.id, true).unwrap();
        let listed = call("list_hosts", json!({})).unwrap();
        assert_eq!(listed["hosts"][0]["alias"], "web-1");
        assert!(core.ai_access_rows().unwrap().hosts.iter().any(|row| row.allowed));

        // A proposal waits in the owner for the person; the client cannot answer it.
        while events.try_recv().is_ok() {}
        let proposal = call.clone();
        let proposing = std::thread::spawn(move || {
            proposal(
                "create_host",
                json!({"alias":"web-2","hostname":"web-2.example.com","user":"frank","port":22}),
            )
        });
        let next_request = || loop {
            match events.recv_timeout(Duration::from_secs(10)).unwrap() {
                Event::Requests => {
                    let waiting = core.ai_requests();
                    if !waiting.is_empty() {
                        break waiting;
                    }
                }
                _ => {}
            }
        };
        let waiting = next_request();
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].alias, "web-2");
        core.answer_ai_request(&waiting[0].id, false).unwrap();
        assert_eq!(proposing.join().unwrap().unwrap_err(), "Host creation was denied.");
        assert!(core.ai_requests().is_empty());
        assert!(core.answer_ai_request(&waiting[0].id, true).is_err());
        assert_eq!(core.snapshot().unwrap().hosts.len(), 1);

        // The person may allow a proposed host with the answer that saves it; the client then uses it without another step.
        let propose = |alias: &str| {
            let (proposal, alias) = (call.clone(), alias.to_owned());
            std::thread::spawn(move || {
                proposal("create_host", json!({"alias": alias, "hostname": format!("{alias}.example.com"), "user": "frank", "port": 22}))
            })
        };
        let proposing = propose("web-2");
        let waiting = next_request();
        assert!(waiting[0].new_host_access.as_ref().is_some_and(|access| !access.allowed && access.offers_access()));
        core.answer_ai_request_allowing_host(&waiting[0].id).unwrap();
        let saved = proposing.join().unwrap().unwrap();
        assert_eq!(saved["ai_access_allowed"], true);
        // The library hears of the host once its access is saved too.
        assert!(std::iter::from_fn(|| events.recv_timeout(Duration::from_secs(10)).ok()).any(|event| matches!(event, Event::HostSaved)));
        assert!(core.ai_access_rows().unwrap().hosts.iter().any(|row| row.name == "web-2" && row.allowed));
        let listed = call("list_hosts", json!({})).unwrap();
        assert!(listed["hosts"].as_array().unwrap().iter().any(|host| host["alias"] == "web-2"), "{listed}");

        // Input goes to an existing interactive program, even when ordinary SSH commands run under Auto-log.
        core.set_ai_approval_mode(crate::mcp::ApprovalMode::AutoLog, true).unwrap();
        // Under Auto-log the same answer is refused and the request keeps waiting: a host is allowed there only from its details.
        let proposing = propose("web-3");
        let waiting = next_request();
        assert!(waiting[0].new_host_access.as_ref().is_some_and(|access| !access.offers_access()));
        assert!(core.answer_ai_request_allowing_host(&waiting[0].id).is_err());
        assert_eq!(core.ai_requests().len(), 1);
        core.answer_ai_request(&waiting[0].id, true).unwrap();
        assert_eq!(proposing.join().unwrap().unwrap()["ai_access_allowed"], false);
        assert!(core.ai_access_rows().unwrap().hosts.iter().any(|row| row.name == "web-3" && !row.allowed && !row.inherited));
        while events.try_recv().is_ok() {}
        let send_input = call.clone();
        let input = std::thread::spawn(move || send_input("send_tmux_input", json!({
            "alias": "web-1",
            "target": {"session_id": "$1", "session_created": "123", "server": "7:120",
                       "window_id": "@2", "pane_id": "%3"},
            "text": "print this line", "enter": true
        })));
        let waiting = next_request();
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].alias, "web-1");
        let review = serde_json::to_string(&waiting[0]).unwrap();
        assert!(review.contains("%3") && review.contains("print this line"));
        core.answer_ai_request(&waiting[0].id, false).unwrap();
        assert!(input.join().unwrap().unwrap_err().to_lowercase().contains("denied"));

        // A Google Cloud profile is this computer's: the client reads its name alone, and proposes its folder under Auto-log too.
        let listed = call("list_google_cloud_profiles", json!({})).unwrap();
        assert_eq!(listed["profiles"].as_array().unwrap().len(), 1, "{listed}");
        assert_eq!(listed["profiles"][0]["name"], serde_json::Value::Null);
        let folder = root.path().to_str().unwrap().to_owned();
        while events.try_recv().is_ok() {}
        let (propose_profile, proposed) = (call.clone(), folder.clone());
        let proposing = std::thread::spawn(move || propose_profile("set_google_cloud_profile", json!({"name": "acme", "folder": proposed})));
        let waiting = next_request();
        assert_eq!((waiting.len(), waiting[0].alias.as_str()), (1, "acme"));
        let proposal = waiting[0].host_proposal.as_ref().unwrap();
        assert_eq!((proposal.kind.as_str(), &proposal.settings[0].1), ("add_google_cloud_profile", &folder));
        core.answer_ai_request(&waiting[0].id, false).unwrap();
        assert_eq!(proposing.join().unwrap().unwrap_err(), "The Google Cloud profile proposal was denied.");
        assert!(call("remove_google_cloud_profile", json!({"name": "acme"})).unwrap_err().contains("no Google Cloud profile of that name"));

        core.set_ai_enabled(false).unwrap();
        assert!(call("list_hosts", json!({})).is_err() && call("list_google_cloud_profiles", json!({})).is_err());
        clients.quit();
    }
}
