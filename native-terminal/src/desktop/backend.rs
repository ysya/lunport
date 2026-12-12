//! Bounded stdio transport to the explicitly selected Lunport backend.
use async_channel::{Receiver, Sender};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{self, SyncSender},
    },
    thread,
};

#[derive(Clone, Debug, Deserialize)]
pub struct Host {
    pub id: String,
    pub name: String,
    pub address: String,
}

fn command(path: &Path) -> Result<Command, String> {
    if !path.is_absolute() {
        return Err("Choose the full path to the Lunport backend executable".into());
    }
    Ok(Command::new(path))
}

#[derive(Default, Deserialize)]
pub(super) struct Catalog {
    pub hosts: Vec<Host>,
    pub databases: Vec<super::databases::Database>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CatalogResponse {
    Ready(Catalog),
    Migration {
        #[serde(rename = "migrationPending")]
        pending: bool,
    },
}

pub(super) fn catalog(backend: &Path) -> Result<Catalog, String> {
    let mut child = command(backend)?
        .arg("--native-workspace-catalog")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    let limit = 8 * 1024 * 1024;
    let read = child
        .stdout
        .take()
        .unwrap()
        .take(limit + 1)
        .read_to_end(&mut bytes);
    if read.is_err() || bytes.len() as u64 > limit {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Could not read the saved record list within its size limit".into());
    }
    if !child.wait().map_err(|e| e.to_string())?.success() {
        return Err("The backend could not load saved records".into());
    }
    match serde_json::from_slice(&bytes) {
        Ok(CatalogResponse::Ready(catalog)) => Ok(catalog),
        Ok(CatalogResponse::Migration { pending: true }) => Err("Open the regular Lunport desktop for this profile to finish moving its library, then refresh.".into()),
        _ => Err("Invalid saved record list".into()),
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TmuxSession {
    pub id: String,
    pub name: String,
    pub created: String,
    pub server: String,
    pub destroy_unattached: bool,
}

#[derive(Debug)]
pub enum Event {
    Output(Vec<u8>),
    Status(String),
    Opened,
    /// How the server of an open terminal is doing.
    Link(crate::link::Link),
    #[cfg(feature = "owned-core")]
    Prompt(Option<Box<lunport_service::desktop_core::terminal::Prompt>>),
    TmuxSessions(Vec<TmuxSession>),
    Ended(String),
    /// The connection dropped, or could not be made, in a way another attempt may get past.
    Lost(String),
}

pub(crate) fn validate_tmux_session_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty()
        || name.len() > 128
        || name.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}') != name
        || name.chars().any(char::is_control)
        || name.contains('\\')
        || name.ends_with(';')
    {
        return Err("Use up to 128 UTF-8 bytes with no leading or trailing spaces, backslashes, control characters or trailing semicolon.");
    }
    Ok(())
}

pub struct Session {
    pub(super) child: Arc<Mutex<Option<Child>>>,
    #[cfg(feature = "owned-core")]
    pub(super) owned: Option<super::owned_session::Owned>,
    pub(super) events: Sender<Event>,
    pub(super) input: SyncSender<(u8, Vec<u8>)>,
}

impl Session {
    pub fn open(
        backend: &Path,
        host_id: &str,
        cols: u16,
        rows: u16,
    ) -> Result<(Self, Receiver<Event>), String> {
        Self::start(
            backend,
            &[
                "--native-workspace-shell",
                host_id,
                &cols.to_string(),
                &rows.to_string(),
            ],
        )
    }

    pub fn open_tmux(backend: &Path, host_id: &str) -> Result<(Self, Receiver<Event>), String> {
        Self::start(backend, &["--native-workspace-tmux", host_id])
    }

    pub fn attach(&self, row: &TmuxSession) -> Result<(), String> {
        self.select(json!({"kind":"attach","id":row.id,"created":row.created,"server":row.server}))
    }

    pub fn create(&self, name: &str) -> Result<(), String> {
        validate_tmux_session_name(name)?;
        self.select(json!({"kind":"create","name":name}))
    }

    fn select(&self, target: Value) -> Result<(), String> {
        self.send(
            1,
            json!({"type":"tmux_select","target":target})
                .to_string()
                .into_bytes(),
        )
    }

    fn start(backend: &Path, args: &[&str]) -> Result<(Self, Receiver<Event>), String> {
        let mut child = command(backend)?
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (input, queue) = mpsc::sync_channel::<(u8, Vec<u8>)>(32);
        let (send, events) = async_channel::bounded(8);
        let owned_child = Arc::new(Mutex::new(Some(child)));
        let session = Self {
            events: send.clone(),
            child: owned_child.clone(),
            #[cfg(feature = "owned-core")]
            owned: None,
            input,
        };
        thread::Builder::new()
            .name("workspace-input".into())
            .spawn(move || {
                write_input(&mut stdin, queue);
            })
            .map_err(|e| e.to_string())?;
        thread::Builder::new()
            .name("workspace-output".into())
            .spawn(move || {
                let end = relay(stdout, &send).unwrap_or_else(Event::Ended);
                let child = owned_child.lock().unwrap().take();
                if let Some(mut child) = child {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                let _ = send.send_blocking(end);
                send.close();
            })
            .map_err(|e| e.to_string())?;
        Ok((session, events))
    }
    pub fn input(&self, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() > 1024 * 1024 {
            return Err("Terminal input exceeds 1 MiB".into());
        }
        self.send(2, bytes.to_vec())
    }
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        if !(1..=1000).contains(&cols) || !(1..=500).contains(&rows) {
            return Err("Invalid terminal size".into());
        }
        self.send(
            1,
            json!({"type":"window_change","cols":cols,"rows":rows})
                .to_string()
                .into_bytes(),
        )
    }
    fn send(&self, kind: u8, bytes: Vec<u8>) -> Result<(), String> {
        if self.events.is_closed() {
            return Err("Terminal closed".into());
        }
        self.input
            .try_send((kind, bytes))
            .map_err(|_| "Terminal input is busy or closed".into())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.events.close();
        if let Some(mut child) = self.child.lock().unwrap().take() {
            let _ = child.kill();
            let _ = thread::Builder::new()
                .name("workspace-child-reaper".into())
                .spawn(move || child.wait());
        }
    }
}

pub(super) fn write_input(mut writer: impl Write, queue: mpsc::Receiver<(u8, Vec<u8>)>) {
    for (kind, batch) in queue {
        for bytes in batch.chunks(32 * 1024) {
            let mut header = [0; 5];
            header[..4].copy_from_slice(&((bytes.len() + 1) as u32).to_be_bytes());
            header[4] = kind;
            if writer
                .write_all(&header)
                .and_then(|_| writer.write_all(bytes))
                .is_err()
            {
                return;
            }
        }
    }
}

/// Relays a session's frames and returns how it finished: `Event::Lost` when another attempt may
/// get past the ending, `Event::Ended` when it would meet the same answer. A dropped connection and
/// a failed connect or input can be tried again; a refused login, a rejected host key, a shell that
/// reported its exit and a stream this reader cannot follow cannot.
pub(super) fn relay(mut stdout: impl Read, send: &Sender<Event>) -> Result<Event, String> {
    let mut reason = String::from("The SSH service closed the connection");
    // Whether the service reported an error or a disconnect since the session last made progress.
    let mut reported = false;
    let mut retryable = false;
    let finish = |reason, retryable| {
        if retryable {
            Event::Lost(reason)
        } else {
            Event::Ended(reason)
        }
    };
    loop {
        let mut header = [0; 4];
        let first = stdout.read(&mut header[..1]).map_err(|e| e.to_string())?;
        if first == 0 {
            // The service went away without reporting an exit.
            return Ok(finish(reason, retryable || !reported));
        }
        stdout
            .read_exact(&mut header[1..])
            .map_err(|e| e.to_string())?;
        let length = u32::from_be_bytes(header) as usize;
        if !(1..=1 << 20).contains(&length) {
            return Err("Invalid terminal frame length".into());
        }
        let mut kind = [0];
        stdout.read_exact(&mut kind).map_err(|e| e.to_string())?;
        let mut bytes = vec![0; length - 1];
        stdout.read_exact(&mut bytes).map_err(|e| e.to_string())?;
        let event = match kind[0] {
            2 => Event::Output(bytes),
            1 => {
                let value: Value =
                    serde_json::from_slice(&bytes).map_err(|_| "Invalid terminal event")?;
                match value["type"].as_str() {
                    Some("tmux_sessions") => {
                        let sessions = Vec::<TmuxSession>::deserialize(&value["sessions"])
                            .map_err(|_| "Invalid tmux session list")?;
                        Event::TmuxSessions(sessions)
                    }
                    Some("opened") => {
                        reported = false;
                        Event::Opened
                    }
                    Some("exited") => {
                        let explicit = !value["code"].is_null() || !value["signal"].is_null();
                        let reason = if let Some(code) = value["code"].as_u64() {
                            format!("Shell exited with code {code}")
                        } else if let Some(signal) = value["signal"].as_str() {
                            format!("Shell ended with signal {signal}")
                        } else {
                            reason
                        };
                        return Ok(finish(reason, retryable && !explicit));
                    }
                    Some("question") => {
                        reported = false;
                        Event::Status("Waiting for approval in Lunport".into())
                    }
                    Some("event") if value["event"] == "link" => {
                        Event::Link(crate::link::Link::deserialize(&value).map_err(|_| "Invalid terminal event")?)
                    }
                    Some("event") => {
                        let status = value["text"]
                            .as_str()
                            .or(value["reason"].as_str())
                            .unwrap_or("Connected")
                            .to_owned();
                        if let Some(event @ ("error" | "disconnected")) = value["event"].as_str() {
                            reason = status.clone();
                            reported = true;
                            retryable = event == "disconnected"
                                || matches!(value["kind"].as_str(), Some("connect" | "input"));
                        }
                        Event::Status(status)
                    }
                    _ => return Err("Unexpected terminal event".into()),
                }
            }
            _ => return Err("Invalid terminal frame".into()),
        };
        send.send_blocking(event).map_err(|_| "Terminal closed")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmux_names_require_text_and_limit_utf8_bytes() {
        for name in ["", " main", "main ", "main\nlogs", "main\\logs", "main;", "main\u{feff}"] {
            assert!(validate_tmux_session_name(name).is_err(), "{name:?}");
        }
        assert!(validate_tmux_session_name("main logs").is_ok());
        assert!(validate_tmux_session_name(&"a".repeat(128)).is_ok());
        assert!(validate_tmux_session_name(&"é".repeat(64)).is_ok());
        assert!(validate_tmux_session_name(&"é".repeat(65)).is_err());
    }

    fn frame(kind: u8, bytes: &[u8]) -> Vec<u8> {
        let mut frame = ((bytes.len() + 1) as u32).to_be_bytes().to_vec();
        frame.push(kind);
        frame.extend_from_slice(bytes);
        frame
    }

    #[test]
    fn the_state_of_the_link_is_no_status_and_no_reason_for_the_end() {
        let mut wire = frame(1, br#"{"type":"opened","session_id":"test"}"#);
        wire.extend(frame(1, br#"{"type":"event","event":"link","round_trip_ms":38,"silent_secs":0}"#));
        wire.extend(frame(1, br#"{"type":"event","event":"link","round_trip_ms":null,"silent_secs":6}"#));
        let (send, events) = async_channel::bounded(8);
        assert!(matches!(relay(&wire[..], &send), Ok(Event::Lost(reason)) if reason == "The SSH service closed the connection"));
        let link = |round_trip_ms, silent_secs| crate::link::Link { round_trip_ms, silent_secs };
        assert!(matches!(events.try_recv(), Ok(Event::Opened)));
        assert!(matches!(events.try_recv(), Ok(Event::Link(told)) if told == link(Some(38), 0)));
        assert!(matches!(events.try_recv(), Ok(Event::Link(told)) if told == link(None, 6)));
    }

    #[test]
    fn reads_final_bytes_before_exit_and_keeps_a_disconnect_reason() {
        let mut wire = frame(1, br#"{"type":"opened","session_id":"test"}"#);
        wire.extend(frame(2, b"final bytes"));
        wire.extend(frame(
            1,
            br#"{"type":"event","event":"disconnected","reason":"Connection lost"}"#,
        ));
        wire.extend(frame(1, br#"{"type":"exited","code":null,"signal":null}"#));
        let (send, events) = async_channel::bounded(8);
        assert!(
            matches!(relay(&wire[..], &send), Ok(Event::Lost(reason)) if reason == "Connection lost")
        );
        assert!(matches!(events.try_recv(), Ok(Event::Opened)));
        assert!(matches!(events.try_recv(),Ok(Event::Output(bytes)) if bytes == b"final bytes"));
        assert!(
            matches!(events.try_recv(),Ok(Event::Status(reason)) if reason == "Connection lost")
        );
    }

    #[test]
    fn only_a_dropped_or_unreachable_connection_may_be_tried_again() {
        let opened = br#"{"type":"opened","session_id":"test"}"#.as_slice();
        let error = |kind: &str| {
            format!(r#"{{"type":"event","event":"error","kind":"{kind}","text":"{kind} failed"}}"#)
                .into_bytes()
        };
        let dropped = br#"{"type":"event","event":"disconnected","reason":"Connection reset by peer"}"#;
        let exited = |code: &str, signal: &str| {
            format!(r#"{{"type":"exited","code":{code},"signal":{signal}}}"#).into_bytes()
        };
        let finish = |messages: &[&[u8]]| {
            let wire: Vec<u8> = messages.iter().flat_map(|m| frame(1, m)).collect();
            let (send, _events) = async_channel::bounded(8);
            relay(&wire[..], &send).unwrap()
        };
        let silent = exited("null", "null");
        assert!(matches!(finish(&[opened]), Event::Lost(_)));
        assert!(
            matches!(finish(&[opened, dropped, &silent]), Event::Lost(reason) if reason == "Connection reset by peer")
        );
        for kind in ["connect", "input"] {
            assert!(matches!(finish(&[&error(kind)]), Event::Lost(_)));
            assert!(matches!(
                finish(&[&error(kind), &silent]),
                Event::Lost(_)
            ));
        }
        for kind in ["auth", "host_key", "host", "shell", "tmux", "protocol", "unsupported"] {
            assert!(
                matches!(finish(&[&error(kind)]), Event::Ended(reason) if reason == format!("{kind} failed"))
            );
            assert!(matches!(
                finish(&[opened, dropped, &error(kind), &silent]),
                Event::Ended(_)
            ));
        }
        for (code, signal) in [("0", "null"), ("7", "null"), ("null", "\"TERM\"")] {
            assert!(matches!(
                finish(&[opened, dropped, &exited(code, signal)]),
                Event::Ended(_)
            ));
        }
        assert!(matches!(finish(&[opened, &silent]), Event::Ended(_)));
        let (send, _events) = async_channel::bounded(8);
        assert!(relay(&[0, 0][..], &send).is_err());
    }

    #[test]
    fn picker_preserves_server_identity_and_destroy_unattached() {
        let frame=frame(1,br#"{"type":"tmux_sessions","sessions":[{"id":"$0","name":"fixture","created":"42","server":"12:18","destroyUnattached":true}]}"#);
        let (send, events) = async_channel::bounded(1);
        relay(&frame[..], &send).unwrap();
        let Event::TmuxSessions(rows) = events.try_recv().unwrap() else {
            panic!("expected picker")
        };
        assert_eq!(
            rows,
            vec![TmuxSession {
                id: "$0".into(),
                name: "fixture".into(),
                created: "42".into(),
                server: "12:18".into(),
                destroy_unattached: true
            }]
        );
    }

    #[test]
    fn truncated_and_oversized_frames_end_with_an_error() {
        let (send, _) = async_channel::bounded(8);
        for broken in [&[0, 0][..], &[0, 0, 0, 2, 2], &[0, 0x11, 0, 1]] {
            assert!(relay(broken, &send).is_err());
        }
    }
}
