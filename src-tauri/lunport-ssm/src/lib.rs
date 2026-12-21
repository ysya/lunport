//! Native Session Manager transport for SSH and remote-host port forwarding.
//! The caller owns TLS, StartSession, cancellation and TerminateSession.

mod smux;
mod wire;

use futures_util::{SinkExt, StreamExt};
use std::collections::{BTreeMap, VecDeque};
use tokio::{
    io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::oneshot,
    time::{self, timeout, Duration, Instant},
};
use tokio_tungstenite::{
    tungstenite::{Bytes, Message},
    WebSocketStream,
};
use wire::{Event, Output};

const WINDOW: usize = 128;
const TIMEOUT: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_secs(1);
// The agent acknowledges input only after the remote server has taken it, so a
// busy server delays this for a long time. Pings detect a dead connection.
const ACKNOWLEDGE: Duration = Duration::from_secs(300);
// Frames kept while an earlier one is missing. The agent has no send window.
const REORDER: usize = 4096;
const TRANSPORT: &str = "SSM WebSocket connection failed.";
const LOCAL: &str = "SSM local stream closed.";
const STALLED: &str = "SSM data channel timed out.";

enum Phase {
    Initial,
    Negotiating,
    Opening,
    AwaitingSynAck(u64),
    Ready,
}

/// An expected remote-host forwarding destination. The receiver signals
/// acceptance of the smux stream by SSM, before any application protocol.
pub struct Remote {
    host: String,
    port: String,
    opened: Option<oneshot::Sender<()>>,
    decoder: smux::Decoder,
}

impl Remote {
    pub fn new(host: &str, port: u16) -> (Self, oneshot::Receiver<()>) {
        let (opened, ready) = oneshot::channel();
        let remote = Self {
            host: host.to_owned(),
            port: port.to_string(),
            opened: Some(opened),
            decoder: smux::Decoder::default(),
        };
        (remote, ready)
    }
}

struct Pending {
    bytes: Bytes,
    sent: Instant,
    retried: Instant,
}

struct Channel<S> {
    socket: WebSocketStream<S>,
    remote: Option<Remote>,
    phase: Phase,
    paused: Option<Instant>,
    next_input: u64,
    pending: BTreeMap<u64, Pending>,
    next_output: u64,
    reordered: BTreeMap<u64, Output>,
    gap: Option<Instant>,
    ready: VecDeque<Bytes>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    async fn send(&mut self, message: Message) -> Result<(), &'static str> {
        timeout(TIMEOUT, self.socket.send(message))
            .await
            .map_err(|_| STALLED)?
            .map_err(|_| TRANSPORT)
    }

    async fn input(&mut self, kind: u32, data: &[u8]) -> Result<(), &'static str> {
        let bytes = wire::encode(wire::INPUT, self.next_input, kind, data);
        self.send(Message::Binary(bytes.clone())).await?;
        let sent = Instant::now();
        self.pending.insert(
            self.next_input,
            Pending {
                bytes,
                sent,
                retried: sent,
            },
        );
        self.next_input += 1;
        Ok(())
    }

    async fn retry(&mut self) -> Result<(), &'static str> {
        if let Some((_, first)) = self.pending.first_key_value() {
            if first.sent.elapsed() >= ACKNOWLEDGE {
                return Err("SSM acknowledgement timed out.");
            }
        }
        // Revisit the least recently sent frame first so a run of lost ACKs
        // cannot cause repeated retries of just the first few frames.
        if let Some(frame) = self
            .pending
            .values_mut()
            .min_by_key(|f| f.retried)
            .filter(|f| f.retried.elapsed() >= RETRY)
        {
            frame.retried = Instant::now();
            let bytes = frame.bytes.clone();
            self.send(Message::Binary(bytes)).await?;
        }
        Ok(())
    }

    // Deadlines measure what the peer has not sent. Leave out the time during
    // which a full local buffer kept us from reading the socket.
    fn postpone(&mut self, held: Duration) {
        for frame in self.pending.values_mut() {
            frame.sent += held;
        }
        for since in [&mut self.gap, &mut self.paused].into_iter().flatten() {
            *since += held;
        }
    }

    // A frame is acknowledged only after we have room to retain it. Never evict
    // acknowledged bytes to make space for a future sequence number.
    async fn receive(&mut self, event: Event) -> Result<bool, &'static str> {
        match event {
            Event::Publication(start) => {
                if start {
                    self.paused = None;
                } else {
                    self.paused.get_or_insert_with(Instant::now);
                }
            }
            Event::Closed => return Ok(false),
            Event::Ack(seq, id) => {
                if let Some(pending) = self.pending.get(&seq) {
                    if wire::message_id(&pending.bytes) != id {
                        return Err(wire::INVALID);
                    }
                    self.pending.remove(&seq);
                    if matches!(self.phase, Phase::AwaitingSynAck(syn) if syn == seq) {
                        if let Some(opened) = self.remote.as_mut().and_then(|r| r.opened.take()) {
                            opened.send(()).map_err(|_| LOCAL)?;
                        }
                        self.phase = Phase::Ready;
                    }
                }
            }
            Event::Stream(seq, id, output) => {
                if seq.saturating_sub(self.next_output) >= REORDER as u64 {
                    return Ok(true); // the agent repeats what is not acknowledged
                }
                if seq >= self.next_output {
                    self.reordered.entry(seq).or_insert(output);
                }
                self.send(Message::Binary(wire::acknowledge(seq, id)))
                    .await?;
                while let Some(frame) = self.reordered.remove(&self.next_output) {
                    self.next_output += 1;
                    self.gap = None;
                    if !self.deliver(frame).await? {
                        return Ok(false);
                    }
                }
                if !self.reordered.is_empty() {
                    self.gap.get_or_insert_with(Instant::now);
                }
            }
        }
        Ok(true)
    }

    async fn deliver(&mut self, frame: Output) -> Result<bool, &'static str> {
        match frame.kind {
            wire::REQUEST if matches!(self.phase, Phase::Initial) => {
                let reply = wire::handshake(&frame.data, self.remote.as_ref())?;
                self.input(wire::RESPONSE, &reply).await?;
                self.phase = Phase::Negotiating;
            }
            wire::COMPLETE if matches!(self.phase, Phase::Negotiating) => {
                if !serde_json::from_slice::<serde_json::Value>(&frame.data)
                    .is_ok_and(|value| value.is_object())
                {
                    return Err(wire::INVALID);
                }
                self.phase = if self.remote.is_some() {
                    Phase::Opening
                } else {
                    Phase::Ready
                };
            }
            wire::OUTPUT if self.remote.is_none() && !matches!(self.phase, Phase::Negotiating) => {
                // Older agents may begin with the SSH stream itself.
                if !frame.data.is_empty() {
                    self.phase = Phase::Ready;
                    self.ready.push_back(frame.data);
                }
            }
            wire::OUTPUT if matches!(self.phase, Phase::Ready | Phase::AwaitingSynAck(_)) => {
                let remote = self.remote.as_mut().ok_or(wire::INVALID)?;
                let (data, open) = remote.decoder.receive(&frame.data)?;
                if !data.is_empty() {
                    self.ready.push_back(data);
                }
                return Ok(open);
            }
            wire::FLAG if matches!(frame.data.as_ref(), [0, 0, 0, 1 | 2]) => return Ok(false),
            wire::FLAG if frame.data.as_ref() == [0, 0, 0, 3] => {
                if self.remote.is_some() {
                    return Err("SSM agent could not connect to the remote port.");
                }
                return Err("SSM agent could not connect to the SSH port.");
            }
            _ => return Err("Unexpected SSM port stream payload."),
        }
        Ok(true)
    }

    async fn run(&mut self, local: DuplexStream) -> Result<(), &'static str> {
        let (mut reader, mut writer) = io::split(local);
        let mut input = [0; 1024];
        let header = if self.remote.is_some() {
            smux::HEADER
        } else {
            0
        };
        let mut buffered = 0;
        let opened = Instant::now();
        let mut last_received = opened;
        let mut last_ping = opened;
        let mut held: Option<Instant> = None;
        let mut timer = time::interval(Duration::from_millis(100));
        timer.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

        loop {
            // A local reader may stop for as long as it likes. Closing its end,
            // not a deadline, is what gives up on it.
            let reading = self.ready.len() < WINDOW;
            if !reading {
                held.get_or_insert_with(Instant::now);
            } else if let Some(since) = held.take() {
                let since = since.elapsed();
                last_received += since;
                self.postpone(since);
            }
            // A later ACK may have arrived before a missing earlier input.
            let window_open = self
                .pending
                .first_key_value()
                .is_none_or(|(&first, _)| self.next_input - first < WINDOW as u64);
            if window_open && self.paused.is_none() {
                if matches!(self.phase, Phase::Opening) {
                    self.phase = Phase::AwaitingSynAck(self.next_input);
                    self.input(wire::OUTPUT, &smux::SYN).await?;
                    continue;
                }
                if matches!(self.phase, Phase::Ready) {
                    if self
                        .remote
                        .as_mut()
                        .is_some_and(|r| std::mem::take(&mut r.decoder.reply_nop))
                    {
                        self.input(wire::OUTPUT, &smux::NOP).await?;
                        continue;
                    }
                    if buffered > 0 {
                        if self.remote.is_some() {
                            input[..header].copy_from_slice(&smux::push_header(buffered));
                        }
                        self.input(wire::OUTPUT, &input[..header + buffered])
                            .await?;
                        buffered = 0;
                        continue;
                    }
                }
            }
            // Partial writes let uploads and incoming acknowledgements progress
            // even while the local reader is applying backpressure.
            tokio::select! {
                n = reader.read(&mut input[header..]), if buffered == 0 && window_open => {
                    buffered = n.map_err(|_| LOCAL)?;
                    if buffered == 0 {
                        return Ok(());
                    }
                }
                n = writer.write(self.ready.front().map_or(&[], Bytes::as_ref)), if !self.ready.is_empty() => {
                    let n = n.map_err(|_| LOCAL)?;
                    if n == 0 {
                        return Err(LOCAL);
                    }
                    let front = self.ready.front_mut().unwrap();
                    *front = front.slice(n..);
                    if front.is_empty() {
                        self.ready.pop_front();
                    }
                }
                message = self.socket.next(), if reading => {
                    last_received = Instant::now();
                    let event = match message {
                        Some(Ok(Message::Binary(data))) => wire::decode(data)?,
                        Some(Ok(Message::Text(text))) => wire::control(text.trim())?,
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Ok(_)) => continue, // tungstenite automatically answers pings
                        Some(Err(_)) => return Err(TRANSPORT),
                    };
                    if !self.receive(event).await? {
                        break;
                    }
                }
                _ = timer.tick() => {
                    if reading {
                        if (!matches!(self.phase, Phase::Ready) && opened.elapsed() >= TIMEOUT)
                            || self.gap.is_some_and(|t| t.elapsed() >= TIMEOUT)
                            || self.paused.is_some_and(|t| t.elapsed() >= ACKNOWLEDGE)
                            || last_received.elapsed() >= 3 * TIMEOUT
                        {
                            return Err(STALLED);
                        }
                        if self.paused.is_none() {
                            self.retry().await?;
                        }
                    }
                    if last_ping.elapsed() >= TIMEOUT {
                        self.send(Message::Ping(Bytes::new())).await?;
                        last_ping = Instant::now();
                    }
                }
            }
        }
        while let Some(chunk) = self.ready.pop_front() {
            writer.write_all(&chunk).await.map_err(|_| LOCAL)?;
        }
        if !self.reordered.is_empty()
            || !matches!(self.phase, Phase::Ready)
            || self.remote.as_ref().is_some_and(|r| r.decoder.incomplete())
        {
            return Err("SSM stream closed before delivery completed.");
        }
        Ok(())
    }
}

/// Open an authenticated Session Manager channel over an established WebSocket
/// and forward one byte stream until either end closes. With no remote host,
/// only an SSH stream is accepted. Dropping this future stops all I/O.
pub async fn pump<S>(
    socket: WebSocketStream<S>,
    token: &str,
    local: DuplexStream,
    remote: Option<Remote>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut channel = Channel {
        socket,
        remote,
        phase: Phase::Initial,
        paused: None,
        next_input: 0,
        pending: BTreeMap::new(),
        next_output: 0,
        reordered: BTreeMap::new(),
        gap: None,
        ready: VecDeque::new(),
    };
    channel.send(wire::open(token)?).await?;
    channel.run(local).await.map_err(String::from)
}

#[cfg(test)]
mod tests;
