//! What the status bar says of a terminal that is open: how fast its server answers, that it does not answer, or a warning about what
//! was typed.
use crate::i18n::{message, tr};
use std::time::{Duration, Instant};

use serde::Deserialize;

/// A warning is shown for at least this long.
const WARNING: Duration = Duration::from_secs(10);

/// How the server was doing when the service looked last.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct Link {
    /// How long the last answer took, unless it came after a silence.
    #[serde(default)]
    pub round_trip_ms: Option<u32>,
    /// For how many seconds there has been neither an answer nor output; 0 while there is.
    #[serde(default)]
    pub silent_secs: u32,
}

impl Link {
    /// A server that answers after 38 ms, or one that stopped answering.
    #[cfg(all(debug_assertions, feature = "owned-core"))]
    pub(crate) fn preview(silent: bool) -> Link {
        if silent { Link { round_trip_ms: None, silent_secs: 12 } } else { Link { round_trip_ms: Some(38), silent_secs: 0 } }
    }

    pub(crate) fn silent(self) -> bool {
        self.silent_secs > 0
    }

    pub(crate) fn label(self) -> String {
        match (self.silent_secs, self.round_trip_ms) {
            (0, None) => tr("Connected").into(),
            (0, Some(0)) => tr("Connected · <1 ms").into(),
            (0, Some(round_trip)) => message("Connected · {0} ms", &[&round_trip]),
            (seconds @ 1..60, _) => message("Not responding for {0} s", &[&seconds]),
            (seconds, _) if seconds % 60 == 0 => message("Not responding for {0} min", &[&(seconds / 60)]),
            (seconds, _) => message("Not responding for {0} min {1} s", &[&(seconds / 60), &(seconds % 60)]),
        }
    }
}

/// What is known of the connection of an open terminal.
#[derive(Clone, Debug, Default)]
pub(crate) struct Health {
    pub(crate) link: Link,
    /// Something the connection did not take, and when that was said.
    warning: Option<(String, Instant)>,
}

impl Health {
    pub(crate) fn warn(&mut self, warning: String, now: Instant) {
        self.warning = Some((warning, now));
    }

    pub(crate) fn warning(&self) -> Option<&str> {
        self.warning.as_ref().map(|(warning, _)| warning.as_str())
    }

    pub(crate) fn dismiss(&mut self) {
        self.warning = None;
    }

    /// The server gave a sign of life at `now`. Returns whether that puts an end to the warning.
    pub(crate) fn heard(&mut self, now: Instant) -> bool {
        self.warning.take_if(|(_, since)| now.saturating_duration_since(*since) >= WARNING).is_some()
    }

    /// The state of the link measured at `now`.
    pub(crate) fn measured(&mut self, link: Link, now: Instant) {
        self.link = link;
        if !link.silent() {
            self.heard(now);
        }
    }

    /// Whether the label tells of something wrong.
    pub(crate) fn troubled(&self) -> bool {
        self.link.silent() || self.warning.is_some()
    }

    pub(crate) fn label(&self) -> String {
        match self.warning() {
            Some(warning) if !self.link.silent() => warning.to_owned(),
            _ => self.link.label(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TYPED: &str = "What you typed did not reach web-1 in time.";

    fn answered(milliseconds: u32) -> Link {
        Link { round_trip_ms: Some(milliseconds), silent_secs: 0 }
    }

    fn silent(seconds: u32) -> Link {
        Link { round_trip_ms: None, silent_secs: seconds }
    }

    #[test]
    fn the_label_tells_how_fast_the_server_answers_or_for_how_long_it_has_not() {
        assert_eq!(Link::default().label(), "Connected", "not measured yet, or just recovered");
        assert_eq!(answered(38).label(), "Connected · 38 ms");
        assert_eq!(answered(0).label(), "Connected · <1 ms");
        assert_eq!(silent(12).label(), "Not responding for 12 s");
        assert_eq!(silent(60).label(), "Not responding for 1 min");
        assert_eq!(silent(125).label(), "Not responding for 2 min 5 s");
    }

    #[test]
    fn a_warning_is_shown_until_the_server_is_heard_ten_seconds_later() {
        let (mut health, start) = (Health::default(), Instant::now());
        health.measured(answered(38), start);
        assert!(!health.troubled() && !health.heard(start), "there is no warning");

        health.warn(TYPED.into(), start);
        assert_eq!((health.label(), health.troubled()), (TYPED.into(), true));
        assert!(!health.heard(start + Duration::from_secs(9)), "too soon to have been read");
        assert!(health.heard(start + Duration::from_secs(10)));
        assert!(!health.heard(start + Duration::from_secs(11)), "once");
        assert_eq!((health.label(), health.troubled()), ("Connected · 38 ms".into(), false));
    }

    #[test]
    fn an_answer_ends_a_warning_as_output_does_and_a_silence_is_told_over_it() {
        let (mut health, start) = (Health::default(), Instant::now());
        health.warn(TYPED.into(), start);
        health.measured(silent(20), start + Duration::from_secs(20));
        assert_eq!(health.label(), "Not responding for 20 s");
        assert_eq!(health.warning(), Some(TYPED));
        health.measured(answered(38), start + Duration::from_secs(21));
        assert_eq!((health.label(), health.warning()), ("Connected · 38 ms".into(), None));
    }
}
