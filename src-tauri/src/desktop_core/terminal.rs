//! A human-selected shell or tmux session. Only its dedicated frame adapter sees the broker.
use super::DesktopCore;
use crate::session::{
    app::{record_directory, AppKeyStore, RecordContext},
    auth_window::{AuthHub, AuthSurface, NativeOwner},
    broker::Broker,
    hostkey_window::{HostKeyAnswer, HostKeyHub, HostKeySurface, WindowConfirmer, HOSTKEY_TIMEOUT},
};
pub use crate::session::{auth_window::AuthRequest, hostkey_window::HostKeyRequest};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prompt {
    HostKey(HostKeyRequest),
    Authentication(AuthRequest),
}
struct Surface {
    notify: Arc<dyn Fn(Option<Prompt>) + Send + Sync>,
    scope: String,
}
impl HostKeySurface for Surface {
    fn changed(&self, requests: &[HostKeyRequest]) {
        (self.notify)(requests.first().cloned().map(|mut request| {
            request.id.insert_str(0, &self.scope);
            Prompt::HostKey(request)
        }))
    }
}
impl AuthSurface for Surface {
    fn changed(&self, requests: &[AuthRequest]) {
        (self.notify)(requests.first().cloned().map(|mut request| {
            request.id.insert_str(0, &self.scope);
            Prompt::Authentication(request)
        }))
    }
}
impl RecordContext for Arc<DesktopCore> {
    fn interactive_credentials(&self) -> &dyn crate::sync::env::Keychain {
        self.credentials.as_ref()
    }
    fn read_env<T>(
        &self,
        read: impl FnOnce(&crate::sync::env::SyncEnv) -> T,
    ) -> Result<T, crate::error::AppError> {
        Ok(read(&self.env(self.credentials.as_ref())))
    }
}

pub(super) struct Services {
    engine: Arc<crate::ssh::russh_engine::RusshEngine>,
    pub(super) gcp: Arc<crate::gcp::rest::RestClient>,
    /// The Google Cloud profiles of this computer, which the token source of `gcp` and of the engine reads too.
    pub(super) google: crate::gcp::profiles::Profiles,
    pub(super) grants: Arc<crate::session::grants::GrantGates>,
}

impl Services {
    /// One token source for the IAP tunnels, the Google APIs and the account actions, so that what one of them learns of a sign-in (a
    /// cached token, an account signed in again or removed) holds for all.
    pub(super) fn over(google: crate::gcp::profiles::Profiles, token_url: &str) -> Services {
        let tokens = Arc::new(crate::gcp::auth::FileStore::over(google.clone(), token_url));
        let options = crate::ssh::russh_engine::EngineOptions { gcp_tokens: Some(tokens.clone()), ..Default::default() };
        Services {
            engine: Arc::new(crate::ssh::russh_engine::RusshEngine::with_options(options)),
            gcp: Arc::new(crate::gcp::rest::RestClient::new(tokens)),
            google,
            grants: Arc::default(),
        }
    }
}

#[derive(Clone)]
pub struct Approvals {
    scope: String,
    host_keys: Arc<HostKeyHub>,
    authentication: Arc<AuthHub>,
}
impl Approvals {
    pub fn answer(&self, prompt: &Prompt, value: Option<String>) -> Result<(), String> {
        let id = match prompt {
            Prompt::HostKey(request) => &request.id,
            Prompt::Authentication(request) => &request.id,
        }
        .strip_prefix(&self.scope)
        .ok_or("This question belongs to another connection.")?;
        match prompt {
            Prompt::HostKey(request) => self.host_keys.resolve(
                id,
                HostKeyAnswer {
                    trust: value.as_ref() == Some(&request.fingerprint),
                    fingerprint: request.fingerprint.clone(),
                },
            ),
            Prompt::Authentication(_) => self
                .authentication
                .resolve(id, value.map(zeroize::Zeroizing::new)),
        }
        .map_err(|e| e.to_string())
    }
}

#[derive(Clone)]
pub(super) struct Interaction {
    approvals: Approvals,
    surface: Arc<Surface>,
    request_id: String,
}

impl Interaction {
    pub(super) fn new(
        kind: &str,
        notify: Arc<dyn Fn(Option<Prompt>) + Send + Sync>,
    ) -> (Approvals, Self) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let request_id = format!("{kind}-{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let scope = format!("{request_id}/");
        let approvals = Approvals {
            scope: scope.clone(),
            host_keys: Arc::default(),
            authentication: Arc::default(),
        };
        let interaction = Self {
            approvals: approvals.clone(),
            surface: Arc::new(Surface { notify, scope }),
            request_id,
        };
        (approvals, interaction)
    }

    pub(super) fn owner(&self, cancel: crate::session::connect::CancelToken) -> NativeOwner {
        NativeOwner {
            hub: self.approvals.authentication.clone(),
            surface: self.surface.clone(),
            request_id: self.request_id.clone(),
            cancel,
            ai: None,
        }
    }
}

pub use crate::ipc::server::Stream as TerminalStream;

impl DesktopCore {
    pub(super) fn terminal_services(&self) -> &Services {
        self.terminals
            .get_or_init(|| Services::over(crate::gcp::profiles::Profiles::of_this_computer(), crate::gcp::auth::TOKEN_URL))
    }

    pub(super) fn human_broker(
        self: &Arc<Self>,
        interaction: &Interaction,
        guard: Option<(
            crate::session::record_directory::SnapshotGuard,
            crate::session::record_directory::PinObserver,
        )>,
    ) -> Arc<Broker> {
        let services = self.terminal_services();
        let owner = self.clone();
        let records = record_directory(self, services.gcp.clone());
        let records = match guard {
            Some((check, confirmed)) => records.with_snapshot_guard(check, confirmed),
            None => records,
        };
        let directory = crate::session::format_directory::FormatDirectory {
            lifecycle: self.runtime.lifecycle.clone(),
            mode: Box::new(move || owner.runtime.core.lock().unwrap().format),
            records: Arc::new(records),
        };
        Broker::with_grant_gates(
            services.engine.clone(),
            Arc::new(directory),
            Arc::new(AppKeyStore { app: self.clone() }),
            self.keychain(),
            Arc::new(WindowConfirmer {
                hub: interaction.approvals.host_keys.clone(),
                surface: interaction.surface.clone(),
                timeout: HOSTKEY_TIMEOUT,
            }),
            crate::session::broker::HELLO_WAIT,
            services.grants.clone(),
        )
    }

    /// Returns a private end of a shell-only framing adapter and its session-scoped challenges.
    pub fn open_terminal(
        self: &Arc<Self>,
        host: &str,
        dimensions: Option<(u16, u16)>,
        notify: Arc<dyn Fn(Option<Prompt>) + Send + Sync>,
    ) -> Result<(TerminalStream, Approvals), String> {
        use std::thread;
        if host.is_empty()
            || host.len() > 256
            || dimensions.is_some_and(|(cols, rows)| {
                !(1..=1000).contains(&cols) || !(1..=500).contains(&rows)
            })
        {
            return Err("Invalid terminal request".into());
        }
        let host = host.to_owned();
        #[cfg(unix)]
        let pair = || TerminalStream::pair().map_err(|e| e.to_string());
        #[cfg(windows)]
        let pair = || crate::ipc::pipe_windows::private_pair().map_err(|e| e.to_string());
        let (peer, connection) = pair()?;
        let (desktop, mut adapter) = pair()?;
        let input = adapter.try_clone().map_err(|e| e.to_string())?;
        let (approvals, interaction) = Interaction::new("terminal", notify);
        let broker = self.human_broker(&interaction, None);
        broker.set_authentication_owner(Arc::new(move |_, cancel| {
            Arc::new(interaction.owner(cancel))
        }));
        thread::Builder::new()
            .name("desktop-ssh-broker".into())
            .spawn(move || broker.serve(peer, Some(std::process::id())))
            .map_err(|e| e.to_string())?;
        thread::Builder::new()
            .name("desktop-ssh-adapter".into())
            .spawn(move || {
                let _ = crate::native_workspace::relay_session(
                    connection,
                    &host,
                    dimensions,
                    input,
                    &mut adapter,
                );
                #[cfg(unix)]
                let _ = adapter.shutdown(std::net::Shutdown::Both);
                #[cfg(windows)]
                adapter.hang_up();
            })
            .map_err(|e| e.to_string())?;
        Ok((desktop, approvals))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        session::{
            auth::KeyStore,
            protocol::{self, Frame, ServerMessage},
        },
        ssh::testing::harness::{self, Sshd, SshdOptions},
        sync::testkit::MemKeychain,
    };
    use std::{sync::mpsc, time::Duration};

    #[test]
    fn owned_shell_checks_the_host_key_before_delivering_output() {
        let Some(tools) = harness::tools() else {
            return;
        };
        let root = tempfile::tempdir().unwrap();
        let (core, _wake) = DesktopCore::activate(
            crate::sync::engine::acquire_engine_lock(root.path()).unwrap(),
            root.path().join("sync-state.json"),
            root.path().join(".ssh"),
            Some(root.path().into()),
            Arc::new(MemKeychain::default()),
        )
        .unwrap();
        core.generate_key("test-key").unwrap();
        let key = core.snapshot().unwrap().keys.remove(0);
        let keys = AppKeyStore { app: core.clone() };
        let server = Sshd::start(
            &tools,
            SshdOptions {
                authorized_keys: vec![keys.key(&key.id).unwrap().public_key],
                extra_config: vec!["ForceCommand echo desktop-shell-ready".into()],
                ..Default::default()
            },
        );
        let draft = crate::desktop_core::HostDraft {
            alias: "web-1".into(),
            hostname: "127.0.0.1".into(),
            port: server.port,
            user: server.user.clone(),
        };
        core.create_host_with_key(&draft, Some(&key)).unwrap();
        let id = core.snapshot().unwrap().hosts.remove(0).id;
        let open = || {
            let (send, prompts) = mpsc::channel();
            let (stream, approvals) = core
                .open_terminal(
                    &id,
                    Some((80, 24)),
                    Arc::new(move |prompt| {
                        let _ = send.send(prompt);
                    }),
                )
                .unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            (stream, approvals, prompts)
        };
        let wait = Duration::from_secs(15);
        let (abandoned, cancelled, notices) = open();
        let stale = notices.recv_timeout(wait).unwrap().expect("first question");
        abandoned.shutdown(std::net::Shutdown::Both).unwrap();
        assert!(notices.recv_timeout(wait).unwrap().is_none());
        assert!(cancelled.answer(&stale, None).is_err());

        let (mut stream, approvals, prompts) = open();
        let prompt = prompts.recv_timeout(wait).unwrap().expect("new question");
        let Prompt::HostKey(request) = &prompt else {
            panic!("expected host key prompt")
        };
        let expected =
            crate::ssh::HostKey::from_openssh_line(&server.host_public_lines[0]).unwrap();
        assert_eq!(request.fingerprint, expected.fingerprint);
        assert_eq!(request.port, server.port);
        assert!(request.ai.is_none());
        approvals
            .answer(&prompt, Some(expected.fingerprint))
            .unwrap();
        let mut output = Vec::new();
        loop {
            match protocol::read_frame(&mut stream)
                .unwrap()
                .expect("shell should exit")
            {
                Frame::Data(bytes) => output.extend_from_slice(&bytes),
                Frame::Control(bytes) => match protocol::decode::<ServerMessage>(&bytes).unwrap() {
                    ServerMessage::Exited { code, .. } => {
                        assert_eq!(code, Some(0));
                        break;
                    }
                    ServerMessage::Event(protocol::Event::Error { text, .. }) => panic!("{text}"),
                    _ => {}
                },
            }
        }
        assert!(String::from_utf8_lossy(&output).contains("desktop-shell-ready"));
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
}
