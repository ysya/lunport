//! A receive-only hint channel. All data and authorization still go through normal rounds.
use super::{active_dispatch, round::Polling};
use crate::sync::{engine::Wake, runtime::SyncCore};
use futures_util::{SinkExt, StreamExt};
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::oneshot;
use tokio_tungstenite::{
    tungstenite::{handshake::client::Request, protocol::WebSocketConfig, Error, Message},
    WebSocketStream,
};

const PING_PERIOD: Duration = Duration::from_secs(60);
const PONG_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const SAFETY_POLL: Duration = Duration::from_secs(6 * 60 * 60);

/// Dropping the sender stops a pending handshake or an open socket, even during logout offline.
struct Listener {
    id: Arc<()>,
    cancel: oneshot::Sender<()>,
    connected: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct Changes {
    listener: Option<Listener>,
    failures: u32,
    retry_at: Option<Instant>,
    reconnect: bool,
}

pub(crate) enum Event {
    Connected,
    Changed,
    Closed,
    Limited(Duration),
}

impl Changes {
    pub(crate) fn online(&self) -> bool {
        self.listener
            .as_ref()
            .is_some_and(|l| l.connected.is_some() && !l.cancel.is_closed())
    }

    // A save can use the HTTP channel before a pending reconnect is due. Keep that
    // deadline even though the save consumed the worker's queued wake-up.
    pub(super) fn reconnect_in(&self) -> Option<Duration> {
        self.retry_at
            .filter(|_| self.reconnect)
            .and_then(|retry| retry.checked_duration_since(Instant::now()))
    }

    /// Called only after a completed active round, under the same lock as session replacement.
    /// The thread owns just the handshake request, never the library, keys or refresh token.
    pub(crate) fn start(core: &mut SyncCore, emit: impl Fn(&Arc<()>, Event) + Send + 'static) {
        let changes = &mut core.central_poll.changes;
        let Some((records, session)) = core.records.as_ref().zip(core.central_session.as_ref())
        else {
            *changes = Self::default();
            return;
        };
        if active_dispatch::signed_in(session, records).is_err() {
            *changes = Self::default();
            return;
        }
        let device = session.device.as_ref().expect("checked active device");
        if changes
            .listener
            .as_ref()
            .is_some_and(|l| !l.cancel.is_closed())
            || changes.retry_at.is_some_and(|t| t > Instant::now())
        {
            return;
        }
        let Some(request) = device.notification_request(&session.profile.origin) else {
            return;
        };
        let (cancel, stop) = oneshot::channel();
        let id = Arc::new(());
        let task_id = id.clone();
        let started = std::thread::Builder::new()
            .name(crate::identity::thread_name("changes"))
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
                    return;
                };
                runtime.block_on(async {
                    tokio::select! {
                        biased;
                        _ = stop => {}
                        end = connect(request, |event| emit(&task_id, event)) => emit(&task_id, end),
                    }
                });
            });
        if started.is_ok() {
            changes.retry_at = None;
            changes.listener = Some(Listener {
                id,
                cancel,
                connected: None,
            });
        }
    }

    /// Ignore late events from a previously selected workspace or sign-in.
    pub(crate) fn event(
        poll: &mut Polling,
        id: &Arc<()>,
        event: Event,
        now: Instant,
    ) -> Option<Wake> {
        let changes = &mut poll.changes;
        let link = changes
            .listener
            .as_mut()
            .filter(|l| Arc::ptr_eq(&l.id, id))?;
        match event {
            Event::Connected => {
                link.connected = Some(now);
                // Cover writes between the last GET and subscription acceptance, including reconnects.
                Some(Wake::Implicit)
            }
            Event::Changed => Some(Wake::Implicit),
            Event::Closed | Event::Limited(_) => {
                let opened = link.connected;
                changes.listener = None;
                if opened.is_some_and(|at| now.duration_since(at) >= PING_PERIOD) {
                    changes.failures = 0;
                }
                let delay = Duration::from_secs((2u64 << changes.failures.min(8)).min(300));
                changes.failures = changes.failures.saturating_add(1);
                changes.retry_at = Some(now + delay);
                changes.reconnect = opened.is_some();
                if let Event::Limited(after) = event {
                    poll.limit(now, after);
                    return Some(Wake::Implicit);
                }
                // A rejected upgrade falls back to normal polling. Losing a live connection
                // must shorten the six-hour safety deadline even when there are no edits.
                opened.map(|_| Wake::Reconnect(delay))
            }
        }
    }
}

async fn connect(request: Request, emit: impl Fn(Event)) -> Event {
    let Ok(tls) = crate::websocket_tls::connector() else {
        return Event::Closed;
    };
    let config = WebSocketConfig::default()
        .max_message_size(Some(128))
        .max_frame_size(Some(128));
    let dial =
        tokio_tungstenite::connect_async_tls_with_config(request, Some(config), true, Some(tls));
    match tokio::time::timeout(Duration::from_secs(10), dial).await {
        Ok(Ok((socket, _))) => listen(socket, emit).await,
        Ok(Err(Error::Http(response))) if response.status() == 429 => {
            let after = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(90)
                .clamp(90, 3600);
            return Event::Limited(Duration::from_secs(after));
        }
        _ => {}
    }
    Event::Closed
}

async fn listen<S>(mut socket: WebSocketStream<S>, emit: impl Fn(Event))
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    emit(Event::Connected);
    let mut deadline = tokio::time::Instant::now() + PING_PERIOD;
    let mut waiting = false;
    let mut last = SystemTime::now();
    loop {
        // A fixed deadline prevents an endless stream of frames from starving the heartbeat.
        let frame = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline) => Err(()),
            frame = socket.next() => Ok(frame),
        };
        let now = SystemTime::now();
        if now.duration_since(last).unwrap_or_default() > PING_PERIOD + PONG_TIMEOUT {
            break; // The computer slept. Re-establish the subscription and catch up.
        }
        last = now;
        match frame {
            Err(_) if !waiting => {
                let ping = socket.send(Message::Ping(Default::default()));
                if !matches!(tokio::time::timeout(PONG_TIMEOUT, ping).await, Ok(Ok(()))) {
                    break;
                }
                waiting = true;
                deadline = tokio::time::Instant::now() + PONG_TIMEOUT;
            }
            Ok(Some(Ok(Message::Pong(_)))) if waiting => {
                waiting = false;
                deadline = tokio::time::Instant::now() + PING_PERIOD;
            }
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
            Ok(Some(Ok(Message::Text(value)))) if value == "changed" => emit(Event::Changed),
            _ => break,
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::sync::central::api::{DeviceSession, DeviceState};
    use tokio_tungstenite::tungstenite::protocol::Role;

    fn session() -> DeviceSession {
        let mut grant = DeviceSession::synthetic_for_test(
            "a".repeat(64),
            DeviceState::Active,
            1,
            Duration::from_secs(300),
        );
        grant.notifications = true;
        grant
    }

    #[test]
    fn only_an_advertised_active_session_opens_a_secure_subscription() {
        let mut device = session();
        let origin = "https://relay.test";
        let request = device.notification_request(origin).unwrap();
        assert_eq!(request.uri(), "wss://relay.test/v1/changes");
        assert!(request.headers()["authorization"].is_sensitive());
        assert_eq!(
            request.headers()["sec-websocket-protocol"],
            "lunport-changes-v1"
        );
        assert!(device
            .notification_request("https://relay.test/a")
            .is_none());
        assert!(device.notification_request("http://localhost").is_none());
        device.notifications = false;
        assert!(device.notification_request(origin).is_none());
        device.notifications = true;
        device.device_state = DeviceState::Pending;
        assert!(device.notification_request(origin).is_none());
        let mut expired = DeviceSession::synthetic_for_test(
            "a".repeat(64),
            DeviceState::Active,
            1,
            Duration::ZERO,
        );
        expired.notifications = true;
        assert!(expired.notification_request(origin).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_live_socket_only_wakes_on_connect_and_change_and_detects_lost_pongs() {
        let (a, b) = tokio::io::duplex(4096);
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        let request = session()
            .notification_request("https://relay.test")
            .unwrap();
        let accept =
            tokio_tungstenite::accept_hdr_async(b, |request: &Request, mut reply: Response| {
                assert_eq!(request.uri(), "/v1/changes");
                assert!(request.headers().contains_key("authorization"));
                assert!(!request.headers().contains_key("origin"));
                reply.headers_mut().insert(
                    "sec-websocket-protocol",
                    "lunport-changes-v1".parse().unwrap(),
                );
                Ok(reply)
            });
        let (client, server) = tokio::join!(tokio_tungstenite::client_async(request, a), accept);
        let (client, _) = client.unwrap();
        let mut server = server.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(listen(client, move |event| {
            tx.send(event).unwrap();
        }));
        assert!(matches!(rx.recv().await, Some(Event::Connected)));
        for _ in 0..10 {
            assert!(matches!(server.next().await, Some(Ok(Message::Ping(_)))));
            server.flush().await.unwrap();
            assert!(rx.try_recv().is_err(), "pings must not run a sync round");
        }
        server.send(Message::Text("changed".into())).await.unwrap();
        assert!(matches!(rx.recv().await, Some(Event::Changed)));
        // Leave the next ping unread, simulating a half-open network connection.
        tokio::time::timeout(PING_PERIOD + PONG_TIMEOUT + Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn unexpected_messages_never_trigger_a_pull() {
        let (a, b) = tokio::io::duplex(4096);
        let client = WebSocketStream::from_raw_socket(a, Role::Client, None).await;
        let mut server = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
        server
            .send(Message::Text("unexpected".into()))
            .await
            .unwrap();
        listen(client, |event| assert!(matches!(event, Event::Connected))).await;
    }

    fn install(poll: &mut Polling) -> (Arc<()>, oneshot::Receiver<()>) {
        let (cancel, stop) = oneshot::channel();
        let id = Arc::new(());
        poll.changes.listener = Some(Listener {
            id: id.clone(),
            cancel,
            connected: None,
        });
        (id, stop)
    }

    #[test]
    fn reconnect_catches_up_and_stale_callbacks_cannot_wake_a_new_owner() {
        let mut poll = Polling::default();
        let now = Instant::now();
        let (id, mut stop) = install(&mut poll);
        assert!(!poll.changes.online());
        assert_eq!(
            Changes::event(&mut poll, &id, Event::Connected, now),
            Some(Wake::Implicit)
        );
        assert!(poll.changes.online());
        assert!(!poll.needs_focus_pull());
        assert_eq!(
            Changes::event(&mut poll, &id, Event::Changed, now),
            Some(Wake::Implicit)
        );
        assert_eq!(
            Changes::event(&mut poll, &id, Event::Closed, now),
            Some(Wake::Reconnect(Duration::from_secs(2)))
        );
        assert!(matches!(
            stop.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(!poll.changes.online());
        assert!(poll.changes.reconnect_in().is_some());
        let (next, _stop) = install(&mut poll);
        assert_eq!(Changes::event(&mut poll, &id, Event::Changed, now), None);
        assert_eq!(
            Changes::event(&mut poll, &next, Event::Connected, now),
            Some(Wake::Implicit)
        );
        assert_eq!(
            Changes::event(&mut poll, &next, Event::Closed, now),
            Some(Wake::Reconnect(Duration::from_secs(4)))
        );
    }

    #[test]
    fn a_blocked_upgrade_falls_back_without_a_retry_loop_and_respects_service_cooldown() {
        let mut poll = Polling::default();
        let now = Instant::now();
        let (id, _stop) = install(&mut poll);
        assert_eq!(Changes::event(&mut poll, &id, Event::Closed, now), None);
        assert!(poll.changes.reconnect_in().is_none());
        let (id, _stop) = install(&mut poll);
        let after = Duration::from_secs(600);
        assert_eq!(
            Changes::event(&mut poll, &id, Event::Limited(after), now),
            Some(Wake::Implicit)
        );
        assert_eq!(poll.service_retry_at, Some(now + after));
    }

    pub(in crate::sync::central) fn connected(poll: &mut Polling) -> oneshot::Receiver<()> {
        let (id, stop) = install(poll);
        Changes::event(poll, &id, Event::Connected, Instant::now());
        stop
    }
}
