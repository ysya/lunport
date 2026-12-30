//! What quitting Lunport ends, and the questions asked before a window closes or the app quits.
#[cfg(feature = "owned-core")]
use crate::i18n::{message, tr};
#[cfg(feature = "owned-core")]
use gpui::{App, Global, PromptLevel, Window};

/// A yes-or-no question: what it asks, what it explains, and its two answers with the refusing one first.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Question {
    pub(crate) title: &'static str,
    pub(crate) detail: Option<String>,
    pub(crate) answers: [&'static str; 2],
}

#[cfg(feature = "owned-core")]
impl Question {
    /// Whether what an editor holds may be dropped, in the words the host editor asks it in.
    pub(crate) fn discard() -> Self {
        Self {
            title: tr("Discard your unsaved changes?"),
            detail: Some(tr("What you changed in this editor has not been saved.").into()),
            answers: [tr("Keep editing"), tr("Discard changes")],
        }
    }
}

/// What ends when Lunport quits.
#[cfg(feature = "owned-core")]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Ending {
    /// How many terminals, tmux sessions and SQL consoles the Workspace holds that closing it would end.
    pub(crate) sessions: usize,
    /// How many tunnels run on this device.
    pub(crate) tunnels: usize,
    /// How many databases have a local port open on this device.
    pub(crate) databases: usize,
    /// Whether an editor holds changes that are not saved.
    pub(crate) unsaved: bool,
    /// Whether quitting installs an update, after which Lunport opens again. Alone it is no reason to ask.
    pub(crate) installs_update: bool,
}

#[cfg(feature = "owned-core")]
impl Ending {
    /// Whether tunnels or database ports run, which only quitting stops.
    pub(crate) fn stops_connections(&self) -> bool {
        self.tunnels > 0 || self.databases > 0
    }

    /// Whether this ends something that `agreed` did not.
    pub(crate) fn exceeds(&self, agreed: &Self) -> bool {
        self.sessions > agreed.sessions
            || self.tunnels > agreed.tunnels
            || self.databases > agreed.databases
            || self.unsaved && !agreed.unsaved
    }

    /// The question to ask before quitting, or `None` when quitting loses nothing. `last_window` is whether closing the last
    /// window is what quits, which the question then says.
    pub(crate) fn question(&self, last_window: bool) -> Option<Question> {
        if self.sessions == 0 && !self.stops_connections() && !self.unsaved {
            return None;
        }
        let running = |count: usize, thing: &str| match count {
            0 => None,
            1 => Some(message("1 running {0}", &[&thing])),
            count => Some(message("{0} running {1}s", &[&count, &thing])),
        };
        let stopped: Vec<String> = [running(self.tunnels, tr("tunnel")), running(self.databases, tr("database"))]
            .into_iter()
            .flatten()
            .collect();
        let mut detail = Vec::new();
        if last_window {
            detail.push(tr("Closing the last window quits Lunport.").to_owned());
        }
        if !stopped.is_empty() {
            detail.push(message("{0} will stop.", &[&stopped.join(tr(" and "))]));
        }
        if self.unsaved {
            detail.push(tr("Unsaved changes in an open editor will be lost.").to_owned());
        }
        Some(Question {
            title: match (self.sessions > 0, self.installs_update) {
                (true, true) => tr("Disconnect open sessions and restart to update?"),
                (true, false) => tr("Disconnect open sessions and quit Lunport?"),
                (false, true) => tr("Restart Lunport to update?"),
                (false, false) => tr("Quit Lunport?"),
            },
            detail: (!detail.is_empty()).then(|| detail.join(" ")),
            answers: [tr("Cancel"), if self.installs_update { tr("Restart") } else { tr("Quit") }],
        })
    }
}

/// Set while the question about quitting is open, so that it is asked once.
#[cfg(feature = "owned-core")]
struct Asking;
#[cfg(feature = "owned-core")]
impl Global for Asking {}

/// Asks `question` on `window` and quits Lunport on a yes.
#[cfg(feature = "owned-core")]
pub(crate) fn ask(question: Question, window: &mut Window, cx: &mut App) {
    ask_then(question, window, cx, |cx| cx.quit());
}

/// Asks `question` on `window` and runs `then` on a yes.
#[cfg(feature = "owned-core")]
pub(crate) fn ask_then(question: Question, window: &mut Window, cx: &mut App, then: impl FnOnce(&mut App) + 'static) {
    if cx.has_global::<Asking>() {
        return;
    }
    cx.set_global(Asking);
    let answer = window.prompt(
        PromptLevel::Warning,
        question.title,
        question.detail.as_deref(),
        &question.answers,
        cx,
    );
    cx.spawn(async move |cx| {
        let agreed = answer.await.ok() == Some(1);
        let _ = cx.update(|cx| {
            cx.remove_global::<Asking>();
            if agreed {
                then(cx);
            }
        });
    })
    .detach();
}

#[cfg(all(test, feature = "owned-core"))]
mod tests {
    use super::*;

    fn detail(ending: Ending, last_window: bool) -> String {
        ending
            .question(last_window)
            .and_then(|question| question.detail)
            .unwrap_or_default()
    }

    #[test]
    fn quitting_with_nothing_open_or_running_asks_nothing() {
        assert_eq!(Ending::default().question(false), None);
        assert_eq!(Ending::default().question(true), None);
    }

    #[test]
    fn quitting_to_install_an_update_asks_only_when_something_ends_and_calls_it_a_restart() {
        let update = Ending {
            installs_update: true,
            ..Default::default()
        };
        assert_eq!(update.question(false), None);
        assert_eq!(
            Ending { sessions: 1, ..update }.question(false),
            Some(Question {
                title: "Disconnect open sessions and restart to update?",
                detail: None,
                answers: ["Cancel", "Restart"],
            })
        );
        assert_eq!(
            Ending { tunnels: 1, ..update }.question(false),
            Some(Question {
                title: "Restart Lunport to update?",
                detail: Some("1 running tunnel will stop.".into()),
                answers: ["Cancel", "Restart"],
            })
        );
    }

    #[test]
    fn a_restart_agreed_to_earlier_covers_no_more_than_it_named() {
        let agreed = Ending {
            sessions: 1,
            tunnels: 1,
            installs_update: true,
            ..Default::default()
        };
        assert!(!Ending::default().exceeds(&agreed));
        assert!(!Ending { installs_update: false, ..agreed }.exceeds(&agreed));
        for more in [
            Ending { sessions: 2, ..agreed },
            Ending { tunnels: 2, ..agreed },
            Ending { databases: 1, ..agreed },
            Ending { unsaved: true, ..agreed },
        ] {
            assert!(more.exceeds(&agreed), "{more:?}");
        }
        assert!(agreed.exceeds(&Ending::default()));
    }

    #[test]
    fn quitting_with_open_sessions_alone_asks_what_it_always_asked() {
        let ending = Ending {
            sessions: 1,
            ..Default::default()
        };
        assert_eq!(
            ending.question(false),
            Some(Question {
                title: "Disconnect open sessions and quit Lunport?",
                detail: None,
                answers: ["Cancel", "Quit"],
            })
        );
    }

    #[test]
    fn quitting_names_the_tunnels_and_database_ports_it_stops() {
        let one = Ending {
            tunnels: 1,
            ..Default::default()
        };
        let question = one.question(false).expect("a running tunnel is asked about");
        assert_eq!(question.title, "Quit Lunport?");
        assert_eq!(question.answers, ["Cancel", "Quit"]);
        assert_eq!(detail(one, false), "1 running tunnel will stop.");
        let ports = Ending {
            databases: 2,
            ..Default::default()
        };
        assert_eq!(detail(ports, false), "2 running databases will stop.");
        let both = Ending {
            sessions: 1,
            tunnels: 3,
            databases: 1,
            ..Default::default()
        };
        assert_eq!(
            both.question(false).map(|question| question.title),
            Some("Disconnect open sessions and quit Lunport?")
        );
        assert_eq!(
            detail(both, false),
            "3 running tunnels and 1 running database will stop."
        );
    }

    #[test]
    fn quitting_says_when_an_editor_holds_unsaved_changes() {
        let ending = Ending {
            tunnels: 1,
            unsaved: true,
            ..Default::default()
        };
        assert_eq!(
            detail(ending, false),
            "1 running tunnel will stop. Unsaved changes in an open editor will be lost."
        );
        let editor = Ending {
            unsaved: true,
            ..Default::default()
        };
        assert_eq!(
            detail(editor, false),
            "Unsaved changes in an open editor will be lost."
        );
    }

    #[test]
    fn closing_the_last_window_says_that_it_quits() {
        let ending = Ending {
            databases: 1,
            ..Default::default()
        };
        assert_eq!(
            detail(ending, true),
            "Closing the last window quits Lunport. 1 running database will stop."
        );
    }
}
