//! Ending the viewed tmux window or the attached session once the person confirms it.
use super::{Port, TmuxView};
use crate::tmux_control::Update;
use gpui::{Context, EventEmitter, PromptLevel, Window};
use std::{
    cell::RefCell,
    rc::{Rc, Weak},
};

/// tmux confirmed that it ended the attached session on request, so its tab has nothing left to show.
pub struct SessionTerminated;
impl EventEmitter<SessionTerminated> for TmuxView {}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    Window { id: String, name: String },
    Session { name: String },
}

impl Target {
    /// The question, what agreeing does on the host, and the button that agrees.
    fn confirmation(&self) -> (&'static str, String, &'static str) {
        match self {
            Self::Window { name, .. } => (
                "Terminate tmux window?",
                format!(
                    "This closes “{}” in every linked session and stops its processes. Any session left without windows also ends.",
                    name.escape_debug()
                ),
                "Terminate window",
            ),
            Self::Session { name } => (
                "Terminate tmux session?",
                format!(
                    "This ends “{}” on the host and stops processes in windows it does not share with other sessions.",
                    name.escape_debug()
                ),
                "Terminate session",
            ),
        }
    }
}

impl TmuxView {
    fn end_target(&self, session: bool) -> Option<Target> {
        let snapshot = self.snapshot.as_ref()?;
        if session {
            return Some(Target::Session {
                name: snapshot.session_name.clone(),
            });
        }
        let window = self.active()?;
        Some(Target::Window {
            id: window.id.clone(),
            name: window.name.clone(),
        })
    }

    /// Asks before ending the attached session, or the window on screen.
    pub(crate) fn request_end(
        &mut self,
        session: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.ending || self.ended {
            return;
        }
        let Some(target) = self.end_target(session) else {
            return;
        };
        let Some(attached) = self
            .port
            .borrow()
            .control
            .attached_session()
            .map(str::to_owned)
        else {
            return;
        };
        let port = Rc::downgrade(&self.port);
        let (question, detail, agree) = target.confirmation();
        let answer = window.prompt(
            PromptLevel::Warning,
            question,
            Some(&detail),
            &["Cancel", agree],
            cx,
        );
        self.ending = true;
        cx.spawn_in(window, async move |view, cx| {
            let agreed = answer.await.ok() == Some(1);
            let _ = view.update_in(cx, |this, window, cx| {
                this.ending = false;
                if agreed {
                    this.end(target, port, &attached, window, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    // The answer applies only to the connection and session the question was asked about.
    fn end(
        &mut self,
        target: Target,
        port: Weak<RefCell<Port>>,
        attached: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.ended
            || !port
                .upgrade()
                .is_some_and(|port| Rc::ptr_eq(&port, &self.port))
            || self.port.borrow().control.attached_session() != Some(attached)
        {
            return;
        }
        let viewed_pane = match &target {
            Target::Window { id, .. } => self
                .active()
                .filter(|window| &window.id == id)
                .map(|window| self.location.pane(window).to_owned()),
            Target::Session { .. } => None,
        };
        let result = self.port.borrow_mut().command(|control| match &target {
            Target::Window { id, .. } => control.kill_window(id),
            Target::Session { .. } => control.kill_session(),
        });
        match result {
            Ok(()) => {
                // The next layout puts the keyboard in the window tmux selects instead.
                if viewed_pane.is_some() {
                    self.layout_from_pane = viewed_pane;
                }
                self.focus.focus(window);
            }
            Err(reason) => self.status = reason,
        }
        cx.notify();
    }

    /// The reply tmux gives to an ended session, for the synthetic workspace.
    pub fn smoke_session_ended(&mut self, cx: &mut Context<Self>) {
        self.apply(vec![Update::SessionEnded], cx);
    }
}

#[cfg(test)]
mod tests {
    use super::Target;

    #[test]
    fn each_question_names_what_ends_and_what_else_stops() {
        let window = Target::Window {
            id: "@4".into(),
            name: "build".into(),
        };
        assert_eq!(
            window.confirmation(),
            (
                "Terminate tmux window?",
                "This closes “build” in every linked session and stops its processes. Any session left without windows also ends.".to_owned(),
                "Terminate window"
            )
        );
        let session = Target::Session {
            name: "deploy".into(),
        };
        assert_eq!(
            session.confirmation(),
            (
                "Terminate tmux session?",
                "This ends “deploy” on the host and stops processes in windows it does not share with other sessions.".to_owned(),
                "Terminate session"
            )
        );
    }

    #[test]
    fn a_name_cannot_hide_or_reorder_the_question() {
        let (_, detail, _) = Target::Session {
            name: "logs\u{202e}\nsafe".into(),
        }
        .confirmation();
        assert!(detail.contains("“logs\\u{202e}\\nsafe”"));
    }
}
