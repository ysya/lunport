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
    /// Whether the Workspace holds terminals, tmux sessions or SQL consoles that closing it would end.
    pub(crate) sessions: bool,
    /// How many tunnels run on this device.
    pub(crate) tunnels: usize,
    /// How many databases have a local port open on this device.
    pub(crate) databases: usize,
    /// Whether an editor holds changes that are not saved.
    pub(crate) unsaved: bool,
}

#[cfg(feature = "owned-core")]
impl Ending {
    /// Whether tunnels or database ports run, which only quitting stops.
    pub(crate) fn stops_connections(&self) -> bool {
        self.tunnels > 0 || self.databases > 0
    }

    /// The question to ask before quitting, or `None` when quitting loses nothing. `last_window` is whether closing the last
    /// window is what quits, which the question then says.
    pub(crate) fn question(&self, last_window: bool) -> Option<Question> {
        if !self.sessions && !self.stops_connections() && !self.unsaved {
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
            title: if self.sessions {
                tr("Disconnect open sessions and quit Lunport?")
            } else {
                tr("Quit Lunport?")
            },
            detail: (!detail.is_empty()).then(|| detail.join(" ")),
            answers: [tr("Cancel"), tr("Quit")],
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
        let quit = answer.await.ok() == Some(1);
        let _ = cx.update(|cx| {
            cx.remove_global::<Asking>();
            if quit {
                cx.quit();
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
    fn quitting_with_open_sessions_alone_asks_what_it_always_asked() {
        let ending = Ending {
            sessions: true,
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
            sessions: true,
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
