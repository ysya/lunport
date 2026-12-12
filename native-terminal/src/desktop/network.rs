//! Notices that this computer woke up, or that its network came back or changed, while a terminal waits to reconnect.
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket},
    time::{Duration, Instant, SystemTime},
};

/// How often a waiting terminal looks.
pub(crate) const LOOK_EVERY: Duration = Duration::from_secs(1);
/// A look that comes this much later than it should means the computer was asleep. A busy or napping process is late by less.
const ASLEEP: Duration = Duration::from_secs(30);

/// The addresses this computer sends from when it uses its default routes, one for each IP version it has a route for.
type Sources = [Option<IpAddr>; 2];

/// The address this computer would send from to reach `there`, or `None` without a route. Connecting a UDP socket only looks the
/// route up: nothing is sent.
fn source(there: IpAddr) -> Option<IpAddr> {
    let any: IpAddr = if there.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect((there, 9)).ok()?;
    Some(socket.local_addr().ok()?.ip()).filter(|source| !source.is_unspecified())
}

/// The sources for two addresses reserved for documentation, which only the default routes lead to.
fn sources() -> Sources {
    [
        source(Ipv4Addr::new(192, 0, 2, 1).into()),
        source(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()),
    ]
}

/// Whether `now` has a way out that `before` did not have.
fn renewed(before: Sources, now: Sources) -> bool {
    now.iter().zip(&before).any(|(now, before)| now.is_some() && now != before)
}

/// Whether the computer slept during a wait meant to last `step`. Which clocks run on during sleep differs between systems, so
/// either of them may tell.
fn slept(step: Duration, monotonic: Duration, wall: Duration) -> bool {
    monotonic.max(wall) > step + ASLEEP
}

pub(crate) struct Watch {
    sources: Sources,
    looked: (Instant, SystemTime),
}

impl Watch {
    pub(crate) fn start() -> Self {
        Self { sources: sources(), looked: (Instant::now(), SystemTime::now()) }
    }

    /// Whether the computer woke up, or its network came back or changed, since the last look `step` ago.
    pub(crate) fn changed(&mut self, step: Duration) -> bool {
        let before = std::mem::replace(self, Self::start());
        let wall = self.looked.1.duration_since(before.looked.1).unwrap_or_default();
        slept(step, self.looked.0 - before.looked.0, wall) || renewed(before.sources, self.sources)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    const CAFE: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
    const SIX: Option<IpAddr> = Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));

    #[test]
    fn a_network_that_comes_back_or_changes_is_noticed_and_one_that_goes_away_is_not() {
        assert!(renewed([None, None], [HOME, None]), "it came back");
        assert!(renewed([HOME, None], [CAFE, None]), "another network");
        assert!(renewed([HOME, None], [HOME, SIX]), "another way out");
        assert!(!renewed([HOME, SIX], [HOME, SIX]));
        assert!(!renewed([HOME, SIX], [HOME, None]), "one way out less");
        assert!(!renewed([HOME, None], [None, None]), "no network to connect over");
    }

    #[test]
    fn a_look_that_comes_far_too_late_means_the_computer_slept_whichever_clock_kept_running() {
        let (second, night) = (Duration::from_secs(1), Duration::from_secs(8 * 60 * 60));
        assert!(slept(second, second, night), "a clock that stops during sleep, as on macOS");
        assert!(slept(second, night, night), "a clock that keeps running");
        assert!(slept(second, night, Duration::ZERO), "the wall clock was set back meanwhile");
        assert!(!slept(second, second, second));
        assert!(!slept(second, Duration::from_secs(12), Duration::from_secs(12)), "a busy computer");
    }

    #[test]
    fn looking_at_this_computers_own_network_twice_notices_nothing() {
        let mut watch = Watch::start();
        assert!(!watch.changed(Duration::ZERO));
    }
}
