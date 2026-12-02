//! Human CLI connections served by the same Records owner as the native desktop.
use super::{
    terminal::{Approvals, Interaction, Prompt},
    DesktopCore,
};
use crate::ipc::server::{Handler, Started, Stream};
use crate::session::broker::{Broker, QUIT_WAIT};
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
}

struct Client {
    approvals: Approvals,
    broker: Arc<Broker>,
}

#[derive(Default)]
struct State {
    closing: bool,
    clients: BTreeMap<u64, Client>,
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
            active.serve(&core, stream, pid, notify.clone());
        });
        match crate::session::app::listen_on(directory, handler).map_err(|e| e.to_string())? {
            Started::Running => Ok(clients),
            Started::OtherInstance => {
                Err("Another Lunport is serving terminal clients in this profile.".into())
            }
        }
    }
}

impl Clients {
    fn serve(
        &self,
        core: &Arc<DesktopCore>,
        stream: Stream,
        pid: u32,
        notify: Arc<dyn Fn(Event) + Send + Sync>,
    ) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let changes = notify.clone();
        let (approvals, interaction) = Interaction::new(
            "cli",
            Arc::new(move |prompt| changes(Event::Prompt(id, prompt))),
        );
        let broker = core.human_broker(&interaction, None);
        broker.set_authentication_owner(Arc::new(move |_, cancel| {
            Arc::new(interaction.owner(cancel))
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
                },
            );
        }
        broker.serve_human_cli(stream, pid, &|| notify(Event::Activate));
        self.state.lock().unwrap().clients.remove(&id);
        notify(Event::Disconnected(id));
    }

    pub fn answer(&self, id: u64, prompt: &Prompt, value: Option<String>) -> Result<(), String> {
        let approvals = self
            .state
            .lock()
            .unwrap()
            .clients
            .get(&id)
            .map(|c| c.approvals.clone())
            .ok_or("The terminal client has disconnected.")?;
        approvals.answer(prompt, value)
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
        let mut other = connect();
        write_control(
            &mut other,
            &ClientMessage::Hello {
                client: ClientKind::Mcp,
                version: MCP_PROTOCOL_VERSION,
                client_info: None,
            },
        )
        .unwrap();
        assert_eq!(
            error(&mut other),
            crate::session::protocol::kinds::UNSUPPORTED
        );
        clients.quit();
    }
}
