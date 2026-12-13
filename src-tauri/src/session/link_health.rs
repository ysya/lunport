//! Whether the server of an open terminal still answers, for a client that asked to be told (`report_link`). The relay runs `watch` on a
//! thread of its own for as long as the shell is open. It asks the destination one question at a time and tells the client how long the
//! answer took, or for how many seconds there has been neither an answer nor output.
//!
//! Keepalive alone decides when a silent connection is given up, minutes later by default, with two exceptions in which waiting that long
//! is pointless: the address the connection uses is no longer one of this computer's while another way to the server is there, and the
//! computer slept. Both leave time for a connection that recovers by itself, because a shell that is given up takes its program with it.
//! An IAP tunnel is never given up here: it carries on over a new network by itself.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant, SystemTime};

use super::protocol::{Event, ServerMessage};
use super::relay::{tell, ClientLink, ShellControl};
use crate::ssh::{Endpoints, Hop, Session};

/// The times the watch goes by. Tests use shorter ones.
#[derive(Clone, Copy, Debug)]
pub(super) struct Pace {
    /// From an answer to the next question.
    pub ask_every: Duration,
    /// How long an answer may take, with no output either, before the client is told that the server is silent.
    pub silent_after: Duration,
    /// How often a question without an answer is looked at, and the client told how long it has been.
    pub look_every: Duration,
    /// How long a silent connection is kept once its address is gone from this computer and there is another way to the server. A VPN
    /// that reconnects brings the address back within this time.
    pub moved: Duration,
    /// How long a silent connection is kept after the computer slept, while there is a way to the server. TCP repeats what was lost at
    /// growing intervals, so one that still works may need this long to show it.
    pub woken: Duration,
}

impl Default for Pace {
    fn default() -> Pace {
        Pace {
            ask_every: Duration::from_secs(5),
            silent_after: Duration::from_secs(5),
            look_every: Duration::from_secs(1),
            moved: Duration::from_secs(10),
            woken: Duration::from_secs(30),
        }
    }
}

/// A wait that took this much longer than it should means the computer was asleep. A busy or napping process is late by less.
const ASLEEP: Duration = Duration::from_secs(30);

/// What this computer's own network says about a silent connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Network {
    /// The connection is a tunnel that looks after its own network, so nothing can be said.
    Unknown,
    /// No way to the server from here.
    Down,
    /// A way to the server from the address the connection uses, or from one next to it.
    Here,
    /// A way to the server, and the connection's own address is gone.
    Moved,
}

/// Why a connection is not waited for any longer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lost {
    Moved,
    Woken,
}

impl Lost {
    fn sentence(self, alias: &str) -> String {
        match self {
            Lost::Moved => format!("Connection to {alias} lost (this computer's network changed)."),
            Lost::Woken => format!("Connection to {alias} lost (no response since this computer woke up)."),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Look {
    Nothing,
    Tell { round_trip: Option<Duration>, silent_secs: u32 },
    GiveUp(Lost),
}

/// What the watch knows of one connection.
struct Health {
    pace: Pace,
    /// When the question that has no answer yet was asked.
    asked: Option<Instant>,
    /// That question has lived through a silence, so the time to its answer says nothing about the connection as it is now.
    stalled: bool,
    /// The client was told that the server is silent.
    silent: bool,
    /// The computer slept and the server has not been heard since.
    woke: Option<Instant>,
    /// Since when, during this silence, there has been a way to the server.
    reachable: Option<Instant>,
    /// Since when, during this silence, the connection's address has been gone.
    moved: Option<Instant>,
}

impl Health {
    fn new(pace: Pace) -> Health {
        Health { pace, asked: None, stalled: false, silent: false, woke: None, reachable: None, moved: None }
    }

    fn ask(&mut self, now: Instant) {
        (self.asked, self.stalled) = (Some(now), false);
    }

    fn woke(&mut self, now: Instant) {
        self.woke = Some(now);
    }

    /// The answer to the question came after `round_trip`.
    fn answered(&mut self, round_trip: Duration) -> Look {
        (self.asked, self.silent) = (None, false);
        (self.woke, self.reachable, self.moved) = (None, None, None);
        Look::Tell { round_trip: (!self.stalled).then_some(round_trip), silent_secs: 0 }
    }

    /// A look at a question that has no answer yet. `output` is when the shell printed last; `network` is asked during a silence only.
    fn look(&mut self, now: Instant, output: Option<Instant>, network: impl FnOnce() -> Network) -> Look {
        let Some(asked) = self.asked else { return Look::Nothing };
        if output > self.woke {
            self.woke = None;
        }
        // The time before the computer woke up is no silence of the server's.
        let heard = [Some(asked), output, self.woke].into_iter().flatten().max().unwrap_or(asked);
        let quiet = now.saturating_duration_since(heard);
        if quiet < self.pace.silent_after {
            (self.reachable, self.moved) = (None, None);
            return if std::mem::take(&mut self.silent) { Look::Tell { round_trip: None, silent_secs: 0 } } else { Look::Nothing };
        }
        self.stalled = true;
        self.silent = true;
        let network = network();
        self.reachable = matches!(network, Network::Here | Network::Moved).then(|| self.reachable.unwrap_or(now));
        self.moved = (network == Network::Moved).then(|| self.moved.unwrap_or(now));
        let lasted = |since: Option<Instant>, limit| since.is_some_and(|since| now.saturating_duration_since(since) >= limit);
        if lasted(self.moved, self.pace.moved) {
            return Look::GiveUp(Lost::Moved);
        }
        if self.woke.is_some() && lasted(self.reachable.max(self.woke), self.pace.woken) && self.reachable.is_some() {
            return Look::GiveUp(Lost::Woken);
        }
        Look::Tell { round_trip: None, silent_secs: quiet.as_secs().clamp(1, u32::MAX.into()) as u32 }
    }
}

/// The address this computer would send from to reach `there`; `None` without a route. Connecting a UDP socket only looks the route up:
/// nothing is sent.
fn source(there: SocketAddr) -> Option<IpAddr> {
    let any: IpAddr = if there.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect(there).ok()?;
    Some(socket.local_addr().ok()?.ip()).filter(|source| !source.is_unspecified())
}

/// Whether `address` is one of this computer's, which is when a socket can be bound to it. Any other failure to bind says nothing.
fn is_ours(mut address: SocketAddr) -> bool {
    address.set_port(0);
    let socket = if address.is_ipv4() { tokio::net::TcpSocket::new_v4() } else { tokio::net::TcpSocket::new_v6() };
    !matches!(socket.and_then(|socket| socket.bind(address)), Err(error) if error.kind() == std::io::ErrorKind::AddrNotAvailable)
}

fn network(endpoints: Option<&Endpoints>) -> Network {
    match endpoints {
        None => Network::Unknown,
        Some(ends) if source(ends.peer).is_none() => Network::Down,
        Some(ends) if is_ours(ends.local) => Network::Here,
        Some(_) => Network::Moved,
    }
}

/// Whether the computer slept during a wait of `step`. Which clocks run on during sleep differs between systems, so either may tell.
fn slept(step: Duration, monotonic: Duration, wall: Duration) -> bool {
    monotonic.max(wall) > step + ASLEEP
}

/// What reaches the watch between its looks.
pub(super) enum Note {
    /// The server answered after this long.
    Answered(Duration),
    /// The shell is over.
    Over,
}

/// Ends the watch when it is dropped.
pub(super) struct Over(Sender<Note>);

impl Over {
    /// Where the answers go.
    pub(super) fn asking(&self) -> Sender<Note> {
        self.0.clone()
    }
}

impl Drop for Over {
    fn drop(&mut self) {
        let _ = self.0.send(Note::Over);
    }
}

pub(super) fn notes() -> (Over, Receiver<Note>) {
    let (sender, receiver) = channel();
    (Over(sender), receiver)
}

/// Watches the connection to `hop`, the destination of `session`, until its shell is over, the client is gone or the connection is given
/// up, which ends the shell with the reason. `asking` is the other end of `notes`.
pub(super) fn watch(session: &dyn Session, link: &dyn ClientLink, control: &ShellControl, hop: &Hop, pace: Pace, asking: Sender<Note>, notes: Receiver<Note>) {
    // Where the person let keepalive wait for ever, the connection is theirs to end.
    let endpoints = session.endpoints().filter(|_| hop.keepalive_max_missed != 0);
    let mut health = Health::new(pace);
    let mut ask_at = Instant::now();
    loop {
        let (now, wall) = (Instant::now(), SystemTime::now());
        if health.asked.is_none() && now >= ask_at {
            let asking = asking.clone();
            health.ask(now);
            session.ping(Box::new(move |round_trip| {
                let _ = asking.send(Note::Answered(round_trip));
            }));
        }
        let step = if health.asked.is_some() { pace.look_every } else { ask_at.saturating_duration_since(now) };
        let seen = match notes.recv_timeout(step) {
            Ok(Note::Over) | Err(RecvTimeoutError::Disconnected) => return,
            Ok(Note::Answered(round_trip)) => {
                ask_at = Instant::now() + pace.ask_every;
                health.answered(round_trip)
            }
            Err(RecvTimeoutError::Timeout) => {
                if slept(step, now.elapsed(), wall.elapsed().unwrap_or_default()) {
                    health.woke(Instant::now());
                }
                health.look(Instant::now(), control.last_output(), || network(endpoints.as_ref()))
            }
        };
        match seen {
            Look::Nothing => {}
            Look::Tell { round_trip, silent_secs } => {
                let round_trip_ms = round_trip.map(|time| time.as_millis().min(u32::MAX.into()) as u32);
                if tell(link, ServerMessage::Event(Event::Link { round_trip_ms, silent_secs })).is_err() {
                    return;
                }
            }
            Look::GiveUp(why) => return control.end(&why.sentence(&hop.alias)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);
    const FAST: Duration = Duration::from_millis(38);

    /// A server asked at second 0, and looked at on whole seconds.
    struct Asked {
        health: Health,
        start: Instant,
        output: Option<Instant>,
    }

    impl Asked {
        fn new() -> Asked {
            let (mut health, start) = (Health::new(Pace::default()), Instant::now());
            health.ask(start);
            Asked { health, start, output: None }
        }

        fn at(&self, second: u32) -> Instant {
            self.start + SECOND * second
        }

        fn look(&mut self, second: u32, network: Network) -> Look {
            self.health.look(self.at(second), self.output, || network)
        }

        /// What the looks at these seconds come to: the first that gives up, if any.
        fn given_up(&mut self, seconds: std::ops::RangeInclusive<u32>, network: Network) -> Option<(u32, Lost)> {
            seconds.into_iter().find_map(|second| match self.look(second, network) {
                Look::GiveUp(why) => Some((second, why)),
                _ => None,
            })
        }
    }

    fn silent(seconds: u32) -> Look {
        Look::Tell { round_trip: None, silent_secs: seconds }
    }

    #[test]
    fn an_answer_tells_how_long_it_took() {
        let mut server = Asked::new();
        assert_eq!(server.health.answered(FAST), Look::Tell { round_trip: Some(FAST), silent_secs: 0 });
        assert_eq!(server.health.asked, None, "the next question may be asked");
    }

    #[test]
    fn an_answer_that_takes_a_few_seconds_is_waited_for_quietly_and_a_longer_silence_is_counted() {
        let mut server = Asked::new();
        for second in 1..5 {
            assert_eq!(server.look(second, Network::Here), Look::Nothing, "second {second}");
        }
        for second in 5..9 {
            assert_eq!(server.look(second, Network::Here), silent(second), "second {second}");
        }
    }

    #[test]
    fn the_time_between_questions_is_no_silence() {
        let mut server = Asked::new();
        server.health.answered(FAST);
        server.health.ask(server.at(5));
        assert_eq!(server.look(6, Network::Here), Look::Nothing);
    }

    #[test]
    fn the_answer_after_a_silence_ends_it_without_calling_the_silence_a_round_trip() {
        let mut server = Asked::new();
        server.look(5, Network::Here);
        assert_eq!(server.health.answered(SECOND * 38), Look::Tell { round_trip: None, silent_secs: 0 });
    }

    #[test]
    fn output_is_a_sign_of_life_too() {
        let mut server = Asked::new();
        server.output = Some(server.at(4));
        assert_eq!(server.look(6, Network::Here), Look::Nothing);
        assert_eq!(server.look(9, Network::Here), silent(5), "counted from the output");
        server.output = Some(server.at(10));
        assert_eq!(server.look(10, Network::Here), Look::Tell { round_trip: None, silent_secs: 0 }, "the silence is over");
        assert_eq!(server.look(11, Network::Here), Look::Nothing, "and said to be once");
        assert_eq!(server.health.answered(SECOND * 12), Look::Tell { round_trip: None, silent_secs: 0 }, "the question waited out the silence");
    }

    #[test]
    fn a_silent_connection_is_left_to_keepalive_while_this_computer_stays_where_it_is() {
        for network in [Network::Here, Network::Down, Network::Unknown] {
            assert_eq!(Asked::new().given_up(5..=600, network), None, "{network:?}");
        }
    }

    #[test]
    fn a_connection_whose_address_is_gone_is_given_up_after_ten_seconds() {
        assert_eq!(Asked::new().given_up(5..=60, Network::Moved), Some((15, Lost::Moved)));
    }

    #[test]
    fn an_address_that_comes_back_in_time_starts_the_count_over() {
        let mut server = Asked::new();
        assert_eq!(server.given_up(5..=14, Network::Moved), None);
        assert_eq!(server.look(15, Network::Here), silent(15));
        assert_eq!(server.given_up(16..=60, Network::Moved), Some((26, Lost::Moved)));
    }

    #[test]
    fn after_a_sleep_a_silent_connection_has_half_a_minute_once_there_is_a_way_to_the_server() {
        let mut server = Asked::new();
        server.health.woke(server.at(2));
        assert_eq!(server.given_up(5..=20, Network::Down), None, "no network yet");
        assert_eq!(server.given_up(21..=100, Network::Here), Some((51, Lost::Woken)));
    }

    #[test]
    fn the_night_the_computer_slept_is_no_silence() {
        let mut server = Asked::new();
        server.health.woke(server.at(30_000));
        assert_eq!(server.look(30_001, Network::Here), Look::Nothing);
        assert_eq!(server.look(30_005, Network::Here), silent(5));
    }

    #[test]
    fn a_tunnel_that_carries_on_by_itself_is_not_given_up_after_a_sleep() {
        let mut server = Asked::new();
        server.health.woke(server.at(2));
        assert_eq!(server.given_up(5..=600, Network::Unknown), None);
    }

    #[test]
    fn a_server_heard_after_the_sleep_is_judged_as_if_there_had_been_none() {
        let mut answered = Asked::new();
        answered.health.woke(answered.at(2));
        answered.health.answered(FAST);
        answered.health.ask(answered.at(10));
        assert_eq!(answered.given_up(11..=600, Network::Here), None);

        let mut printed = Asked::new();
        printed.health.woke(printed.at(2));
        printed.output = Some(printed.at(3));
        assert_eq!(printed.given_up(5..=600, Network::Here), None);
    }

    #[test]
    fn this_computers_own_address_is_here_and_one_it_never_had_is_gone() {
        let server = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let here = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let path = Endpoints { local: here.local_addr().unwrap(), peer: here.peer_addr().unwrap() };
        assert_eq!(network(Some(&path)), Network::Here);
        // An address reserved for documentation, which no computer has.
        let gone = Endpoints { local: (Ipv4Addr::new(192, 0, 2, 10), 50000).into(), ..path };
        assert_eq!(network(Some(&gone)), Network::Moved);
        assert_eq!(network(None), Network::Unknown);
    }

    #[test]
    fn a_wait_that_took_far_too_long_means_the_computer_slept_whichever_clock_kept_running() {
        let night = Duration::from_secs(8 * 60 * 60);
        assert!(slept(SECOND, SECOND, night));
        assert!(slept(SECOND, night, night));
        assert!(!slept(SECOND * 5, SECOND * 5, SECOND * 5));
        assert!(!slept(SECOND, SECOND * 12, SECOND * 12), "a busy computer");
    }
}
