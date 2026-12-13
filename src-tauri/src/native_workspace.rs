//! Private, single-purpose stdio entry points for the native desktop.
pub(crate) mod databases;

use crate::ipc::server::Stream;
use crate::session::protocol::{self, ClientKind, ClientMessage, Frame, HostQuery, PtyRequest};
use std::{
    ffi::OsString,
    io::{self, Read, Write},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

pub fn dispatch(args: &[OsString]) -> Option<Result<(), String>> {
    match args.first()?.to_str()? {
        "--native-workspace-catalog" => Some((|| {
            if args.len() != 1 {
                return Err("Unexpected catalog argument".into());
            }
            let root = crate::fsutil::app_data_root().map_err(|e| e.to_string())?;
            if crate::identity_migration::catalog_data_pending(&root, crate::app_profile::CURRENT)?
            {
                return serde_json::to_writer(
                    io::stdout().lock(),
                    &serde_json::json!({"migrationPending":true}),
                )
                .map_err(|e| e.to_string());
            }
            let path = crate::sync::state::state_path().map_err(|e| e.to_string())?;
            list(&path, io::stdout().lock())
        })()),
        "--native-workspace-shell" | "--native-workspace-tmux" => {
            let result = open(args);
            if let Err(text) = &result {
                let message = protocol::ServerMessage::Event(protocol::Event::Error {
                    kind: protocol::kinds::CONNECT.into(),
                    text: text.clone(),
                });
                let _ = protocol::write_control(&mut io::stdout().lock(), &message);
            }
            Some(result)
        }
        _ => None,
    }
}

fn open(args: &[OsString]) -> Result<(), String> {
    let (id, dimensions) = match args {
        [flag, id] if flag == "--native-workspace-tmux" => (id, None),
        [flag, id, cols, rows] if flag == "--native-workspace-shell" => {
            let cols = cols
                .to_str()
                .and_then(|s| s.parse().ok())
                .ok_or("Invalid columns")?;
            let rows = rows
                .to_str()
                .and_then(|s| s.parse().ok())
                .ok_or("Invalid rows")?;
            size(cols, rows)?;
            (id, Some((cols, rows)))
        }
        _ => return Err("Invalid native terminal arguments".into()),
    };
    let id = id
        .to_str()
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or("Invalid host ID")?;
    crate::identity_migration::run_before_startup(crate::identity_migration::Entry::Connect, false);
    let stream = crate::cli::reach_broker()?;
    #[cfg(unix)]
    crate::ipc::server::peer(&stream).map_err(|_| "Cannot verify the SSH service owner")?;
    relay_session(stream, id, dimensions, io::stdin(), io::stdout().lock())
}

fn list(path: &Path, out: impl Write) -> Result<(), String> {
    let mut hosts = Vec::new();
    let mut databases = Vec::new();
    let exists = match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.to_string()),
    };
    if exists {
        let mut names = std::collections::HashMap::new();
        let state =
            crate::sync::record_runtime::read_saved_records(path).map_err(|e| e.to_string())?;
        for view in crate::sync::record_repository::list_hosts(&state).map_err(|e| e.to_string())? {
            let host = view.host;
            names.insert(host.id.clone(), host.payload.alias.clone());
            hosts.push(serde_json::json!({"id":host.id,"name":host.payload.alias,"address":view.effective_payload.hostname}));
        }
        databases = databases::list(&state, &names);
    }
    serde_json::to_writer(
        out,
        &serde_json::json!({"hosts":hosts,"databases":databases}),
    )
    .map_err(|e| e.to_string())
}

fn size(cols: u16, rows: u16) -> Result<(), String> {
    if (1..=1000).contains(&cols) && (1..=500).contains(&rows) {
        Ok(())
    } else {
        Err("Invalid terminal size".into())
    }
}

pub(crate) fn relay_session(
    mut stream: Stream,
    id: &str,
    dimensions: Option<(u16, u16)>,
    mut input: impl Read + Send + 'static,
    mut output: impl Write,
) -> Result<(), String> {
    let mut writer = stream.try_clone().map_err(|e| e.to_string())?;
    protocol::write_control(
        &mut writer,
        &ClientMessage::Hello {
            client: ClientKind::Connect,
            version: protocol::PROTOCOL_VERSION,
            client_info: None,
        },
    )
    .map_err(|e| e.to_string())?;
    let host = HostQuery::Id(id.into());
    let request = match dimensions {
        Some((cols, rows)) => ClientMessage::OpenShell {
            host,
            pty: PtyRequest {
                cols,
                rows,
                term: "xterm-256color".into(),
            },
            report_link: true,
        },
        None => ClientMessage::OpenTmux { host, report_link: true },
    };
    protocol::write_control(&mut writer, &request).map_err(|e| e.to_string())?;
    let selecting = Arc::new(AtomicBool::new(false));
    let input_selecting = Arc::clone(&selecting);
    std::thread::Builder::new()
        .name("native-shell-input".into())
        .spawn(move || {
            while let Ok(Some(frame)) = protocol::read_frame(&mut input) {
                let result = match frame {
                    Frame::Data(bytes) if bytes.len() <= protocol::DATA_CHUNK => {
                        protocol::write_data(&mut writer, &bytes)
                    }
                    Frame::Control(bytes) => match protocol::decode::<ClientMessage>(&bytes) {
                        Ok(ClientMessage::WindowChange { cols, rows })
                            if size(cols, rows).is_ok() =>
                        {
                            protocol::write_control(
                                &mut writer,
                                &ClientMessage::WindowChange { cols, rows },
                            )
                        }
                        Ok(selection @ ClientMessage::TmuxSelect { .. })
                            if input_selecting.swap(false, Ordering::AcqRel) =>
                        {
                            protocol::write_control(&mut writer, &selection)
                        }
                        _ => break,
                    },
                    _ => break,
                };
                if result.is_err() {
                    break;
                }
            }
            let _ = protocol::write_control(&mut writer, &ClientMessage::Close);
            #[cfg(unix)]
            let _ = writer.shutdown(std::net::Shutdown::Write);
        })
        .map_err(|e| e.to_string())?;
    while let Some(frame) = protocol::read_frame(&mut stream).map_err(|e| e.to_string())? {
        match frame {
            Frame::Control(bytes) => {
                if dimensions.is_none()
                    && matches!(
                        protocol::decode::<protocol::ServerMessage>(&bytes)?,
                        protocol::ServerMessage::TmuxSessions { .. }
                    )
                {
                    selecting.store(true, Ordering::Release);
                }
                protocol::write_frame(&mut output, protocol::CONTROL, &bytes)
            }
            Frame::Data(bytes) => protocol::write_data(&mut output, &bytes),
        }
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        session::{
            broker::Broker,
            protocol::ServerMessage,
            testing::{Decision, FakeConfirmer, FakeDirectory, FakeKeys},
        },
        ssh::{
            russh_engine::{EngineOptions, RusshEngine},
            testing::{
                fixture::{Server, SH_SHELL},
                harness,
            },
            AuthMethod, Hop,
        },
        sync::testkit::MemKeychain,
    };
    use std::{sync::Arc, time::Duration};

    #[test]
    fn host_catalog_only_emits_summary_and_leaves_saved_records_intact() {
        use crate::sync::{record_repository, record_runtime, records_v3::HostScope};
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("sync-state.json");
        let mut bytes = Vec::new();
        list(&path, &mut bytes).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"hosts":[],"databases":[]})
        );
        assert!(!path.exists());
        let record_runtime::StartupProbe::Records { state, .. } =
            record_runtime::probe_startup(&path, "fixture")
        else {
            panic!("fresh records")
        };
        let payload = serde_json::from_value(serde_json::json!({
          "schema":2, "alias":"web-1", "hostname":"web-1.example.com", "auth":"password",
          "user":"frank", "notes":"private test notes"
        }))
        .unwrap();
        let state = record_repository::create_host(
            &state,
            "0000000000000001",
            HostScope::Local,
            payload,
            1,
        )
        .unwrap();
        record_runtime::save_active(&path, &state).unwrap();
        let original = std::fs::read(&path).unwrap();
        bytes.clear();
        list(&path, &mut bytes).unwrap();
        let rows: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            rows,
            serde_json::json!({"hosts":[{"id":"0000000000000001","name":"web-1","address":"web-1.example.com"}],"databases":[]})
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }

    #[test]
    fn catalog_checks_only_its_profiles_old_data_without_creating_new_data() {
        use crate::app_profile::AppProfile::{Development, Production};
        for (profile, other) in [(Development, Production), (Production, Development)] {
            let parent = tempfile::tempdir().unwrap();
            let root = parent.path().join(profile.identifier());
            std::fs::create_dir(parent.path().join(crate::legacy_identity::of(other).app_id))
                .unwrap();
            assert!(!crate::identity_migration::catalog_data_pending(&root, profile).unwrap());
            std::fs::create_dir(
                parent
                    .path()
                    .join(crate::legacy_identity::of(profile).app_id),
            )
            .unwrap();
            assert!(crate::identity_migration::catalog_data_pending(&root, profile).unwrap());
            assert!(!root.exists());
            std::fs::create_dir(&root).unwrap();
            let journal = root.join("identity-migration.json");
            std::fs::write(&journal, br#"{"data_root":"done"}"#).unwrap();
            assert!(!crate::identity_migration::catalog_data_pending(&root, profile).unwrap());
            assert_eq!(std::fs::read(journal).unwrap(), br#"{"data_root":"done"}"#);
        }
    }

    fn fixture_broker(server: &Server) -> Arc<Broker> {
        fixture_broker_on(server, RusshEngine::new())
    }

    fn fixture_broker_on(server: &Server, engine: RusshEngine) -> Arc<Broker> {
        let directory = FakeDirectory::new()
            .with_hop(Hop::new(
                "web-1",
                "web-1",
                "127.0.0.1",
                server.sshd.port,
                &server.sshd.user,
                AuthMethod::Key {
                    key_id: "test-key".into(),
                },
            ))
            .with_pin("web-1", server.host_key());
        Broker::new(
            Arc::new(engine),
            Arc::new(directory),
            Arc::new(FakeKeys::new().with_key("test-key", "test", &server.key.private_text)),
            Arc::new(MemKeychain::default()),
            Arc::new(FakeConfirmer::deciding(vec![Decision::Trust])),
        )
    }

    fn start_bridge(
        broker: &Arc<Broker>,
        dimensions: Option<(u16, u16)>,
    ) -> (
        Stream,
        std::thread::JoinHandle<()>,
        std::thread::JoinHandle<Result<(), String>>,
    ) {
        let (connection, peer) = Stream::pair().unwrap();
        let (desktop, adapter) = Stream::pair().unwrap();
        desktop
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let serving = {
            let broker = broker.clone();
            std::thread::spawn(move || broker.serve(peer, Some(std::process::id())))
        };
        let bridge = std::thread::spawn(move || {
            relay_session(
                connection,
                "web-1",
                dimensions,
                adapter.try_clone().unwrap(),
                adapter,
            )
        });
        (desktop, serving, bridge)
    }

    #[test]
    fn native_shell_delivers_resized_final_output_before_exit() {
        let Some(tools) = harness::tools() else {
            return;
        };
        let server = Server::start(&tools, &[SH_SHELL]);
        let broker = fixture_broker(&server);
        let (mut desktop, serving, bridge) = start_bridge(&broker, Some((80, 24)));
        let mut opened = false;
        let mut measured = false;
        let mut sent = false;
        let mut output = Vec::new();
        loop {
            match protocol::read_frame(&mut desktop)
                .unwrap()
                .expect("shell must report exit")
            {
                Frame::Data(bytes) => output.extend_from_slice(&bytes),
                Frame::Control(bytes) => match protocol::decode::<ServerMessage>(&bytes).unwrap() {
                    ServerMessage::Opened { .. } => opened = true,
                    ServerMessage::Event(protocol::Event::Link { round_trip_ms, .. }) => {
                        assert!(opened);
                        measured |= round_trip_ms.is_some();
                    }
                    ServerMessage::Exited { code, .. } => {
                        assert_eq!(code, Some(7));
                        break;
                    }
                    _ => {}
                },
            }
            if measured && !sent && output.windows(2).any(|pair| pair == b"$ ") {
                protocol::write_control(
                    &mut desktop,
                    &ClientMessage::WindowChange { cols: 97, rows: 43 },
                )
                .unwrap();
                protocol::write_data(
                    &mut desktop,
                    b"stty size; printf 'terminal-%s\\n' done; exit 7\r",
                )
                .unwrap();
                sent = true;
            }
        }
        let text = String::from_utf8_lossy(&output);
        assert!(
            text.contains("43 97") && text.contains("terminal-done"),
            "{text}"
        );
        drop(desktop);
        bridge.join().unwrap().unwrap();
        serving.join().unwrap();
        assert!(!broker.has_sessions());
    }

    /// The desktop takes a shell's output more slowly than the server prints it. Every part of the way waits for the next one, so the
    /// output arrives late and whole, with the shell's exit after it.
    #[test]
    fn a_desktop_slower_than_the_server_gets_all_of_the_output() {
        let Some(tools) = harness::tools() else {
            return;
        };
        let server = Server::start(&tools, &[SH_SHELL]);
        let small_queue = EngineOptions {
            shell_queue_bytes: 256 * 1024,
            ..EngineOptions::default()
        };
        let broker = fixture_broker_on(&server, RusshEngine::with_options(small_queue));
        let (mut desktop, serving, bridge) = start_bridge(&broker, Some((80, 24)));
        let (mut opened, mut sent) = (false, false);
        let mut output = Vec::new();
        loop {
            match protocol::read_frame(&mut desktop)
                .unwrap()
                .expect("shell must report exit")
            {
                Frame::Data(bytes) => {
                    output.extend_from_slice(&bytes);
                    if opened && !sent && output.windows(2).any(|pair| pair == b"$ ") {
                        // About 3 MiB, many times what the engine's queue and the sockets on the way hold together.
                        protocol::write_data(&mut desktop, b"seq 1 400000; exit 7\r").unwrap();
                        sent = true;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Frame::Control(bytes) => match protocol::decode::<ServerMessage>(&bytes).unwrap() {
                    ServerMessage::Opened { .. } => opened = true,
                    ServerMessage::Exited { code, .. } => {
                        assert_eq!(code, Some(7));
                        break;
                    }
                    _ => {}
                },
            }
        }
        let text = String::from_utf8_lossy(&output);
        let notice = text
            .find("Lunport dropped")
            .map(|at| text[at..].chars().take(80).collect::<String>());
        assert_eq!(notice, None, "output was dropped");
        let numbers: Vec<u32> = text
            .lines()
            .filter_map(|line| line.trim().parse().ok())
            .collect();
        assert_eq!(numbers.len(), 400_000, "every line arrived");
        assert!(
            numbers
                .iter()
                .zip(1..)
                .all(|(number, expected)| *number == expected),
            "in order"
        );
        drop(desktop);
        bridge.join().unwrap().unwrap();
        serving.join().unwrap();
        assert!(!broker.has_sessions());
    }

    #[test]
    fn a_selection_before_discovery_never_reaches_the_broker() {
        for dimensions in [Some((80, 24)), None] {
            let (transport, mut broker) = Stream::pair().unwrap();
            let mut input = Vec::new();
            protocol::write_control(
                &mut input,
                &ClientMessage::TmuxSelect {
                    target: protocol::TmuxTarget::Create {
                        name: "fixture".into(),
                    },
                },
            )
            .unwrap();
            let worker = std::thread::spawn(move || {
                relay_session(
                    transport,
                    "web-1",
                    dimensions,
                    std::io::Cursor::new(input),
                    Vec::new(),
                )
            });
            for wanted in [
                "hello",
                if dimensions.is_some() {
                    "open_shell"
                } else {
                    "open_tmux"
                },
                "close",
            ] {
                let Some(Frame::Control(frame)) = protocol::read_frame(&mut broker).unwrap() else {
                    panic!("missing control frame")
                };
                let message = protocol::decode::<serde_json::Value>(&frame).unwrap();
                assert_eq!(message["type"], wanted);
                if wanted.starts_with("open_") {
                    assert_eq!(message["report_link"], true, "the desktop shows how the connection is doing");
                }
            }
            drop(broker);
            worker.join().unwrap().unwrap();
        }
    }

    #[test]
    fn tmux_bridge_attaches_and_refuses_a_stale_server_identity() {
        use crate::session::protocol::TmuxTarget;
        use std::process::Command;
        let Some(tools) = harness::tools() else {
            return;
        };
        let Some(tmux) = std::env::var_os("PATH").and_then(|p| {
            std::env::split_paths(&p)
                .map(|dir| dir.join("tmux"))
                .find(|p| p.is_file())
        }) else {
            eprintln!("skipped: tmux is unavailable");
            return;
        };
        let scratch = tempfile::tempdir_in("/tmp").unwrap();
        let cmd = |args: &[&str]| {
            Command::new(&tmux)
                .env_remove("TMUX")
                .env("TMUX_TMPDIR", scratch.path())
                .args(["-f", "/dev/null"])
                .args(args)
                .output()
                .unwrap()
        };
        assert!(
            cmd(&["new-session", "-d", "-s", "fixture", "/bin/sleep", "45"])
                .status
                .success()
        );
        let force = format!(
            "ForceCommand env -u TMUX TMUX_TMPDIR={} /bin/sh -c \"$SSH_ORIGINAL_COMMAND\"",
            crate::connect::shell_quote(scratch.path().to_str().unwrap())
        );
        let server = Server::start(&tools, &[&force]);
        let broker = fixture_broker(&server);
        for stale in [true, false] {
            let (mut desktop, serving, bridge) = start_bridge(&broker, None);
            let mut evidence = Vec::new();
            let mut selected = false;
            loop {
                let frame = protocol::read_frame(&mut desktop)
                    .unwrap()
                    .expect("missing tmux response");
                match frame {
                    Frame::Control(data) => match protocol::decode::<ServerMessage>(&data).unwrap()
                    {
                        ServerMessage::TmuxSessions { sessions } => {
                            assert_eq!(sessions.len(), 1);
                            let row = &sessions[0];
                            assert_eq!(row.name, "fixture");
                            let target = TmuxTarget::Attach {
                                id: row.id.clone(),
                                created: row.created.clone(),
                                server: if stale {
                                    "0:0".into()
                                } else {
                                    row.server.clone()
                                },
                            };
                            protocol::write_control(
                                &mut desktop,
                                &ClientMessage::TmuxSelect { target },
                            )
                            .unwrap();
                            selected = true;
                        }
                        ServerMessage::Event(protocol::Event::Error { text, .. }) => {
                            assert!(stale && text.contains("changed or ended"), "{text}");
                            break;
                        }
                        ServerMessage::Opened { .. } => assert!(!stale),
                        ServerMessage::Exited { .. } => panic!("tmux ended before responding"),
                        _ => {}
                    },
                    Frame::Data(data) => {
                        assert!(!stale);
                        evidence.extend_from_slice(&data);
                        if String::from_utf8_lossy(&evidence)
                            .contains("%session-changed $0 fixture")
                        {
                            break;
                        }
                    }
                }
            }
            assert!(selected);
            desktop.shutdown(std::net::Shutdown::Write).unwrap();
            while protocol::read_frame(&mut desktop).unwrap().is_some() {}
            bridge.join().unwrap().unwrap();
            serving.join().unwrap();
            assert!(!broker.has_sessions());
        }
        assert!(cmd(&["has-session", "-t", "fixture"]).status.success());
        assert!(cmd(&["kill-server"]).status.success());
    }
}
