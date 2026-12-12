//! Ending a tmux window or the attached session once the person confirms it.
use super::{Snapshot, TmuxView, pane_actions::PaneTarget};
use gpui::{App, Context, EventEmitter, PromptLevel, Window};

/// The tmux client left the session this workspace represents.
pub struct WorkspaceClosed;
impl EventEmitter<WorkspaceClosed> for TmuxView {}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    Window { id: String, name: String },
    Session { name: String },
}

impl Target {
    fn window(model: &Snapshot, id: &str) -> Option<Self> {
        let window = model.windows.iter().find(|candidate| candidate.id == id)?;
        Some(Self::Window {
            id: window.id.clone(),
            name: window.name.clone(),
        })
    }

    fn exists_in(&self, model: &Snapshot) -> bool {
        match self {
            Self::Window { id, .. } => model.windows.iter().any(|window| &window.id == id),
            Self::Session { .. } => true,
        }
    }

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
    /// Asks before ending the attached session, or the window on screen.
    pub(crate) fn request_end(
        &mut self,
        session: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !session {
            if let Some(id) = self.active().map(|window| window.id.clone()) {
                self.request_end_window(&id, window, cx);
            }
            return;
        }
        if let Some(model) = self.snapshot.as_ref() {
            self.request_end_target(
                Target::Session { name: model.session_name.clone() },
                window,
                cx,
            );
        }
    }

    /// Asks before closing the supplied window without selecting it.
    pub(crate) fn request_end_window(
        &mut self,
        id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(target) = self.snapshot.as_ref().and_then(|model| Target::window(model, id)) {
            self.request_end_target(target, window, cx);
        }
    }

    fn request_end_target(
        &mut self,
        target: Target,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.ending {
            return;
        }
        let Some(session) = self.layout_target() else {
            return;
        };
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
                if !session.same_port(this) {
                    return;
                }
                this.ending = false;
                if let Some(model) = session.current(this) {
                    if agreed && target.exists_in(model) {
                        this.end(target, window, cx);
                    } else {
                        if agreed {
                            this.status = "The tmux window closed while confirmation was open.".into();
                        }
                        this.focus(window, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn end(&mut self, target: Target, window: &mut Window, cx: &mut Context<Self>) {
        let ending_session = matches!(&target, Target::Session { .. });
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
            Ok(()) if viewed_pane.is_some() || ending_session => {
                // A viewed window that closes hands focus to the next layout.
                if viewed_pane.is_some() {
                    self.layout_from_pane = viewed_pane;
                }
                self.focus.focus(window);
            }
            Ok(()) => self.focus(window, cx),
            Err(reason) => self.status = reason,
        }
        cx.notify();
    }

    pub(super) fn request_close_pane(
        &mut self,
        target: PaneTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(state) = self.pane_state(&target).filter(|_| !self.ending) else {
            return;
        };
        let detail = pane_confirmation(&target.pane_id, state.dead, state.pane_count == 1);
        let answer = window.prompt(
            PromptLevel::Warning,
            "Close tmux pane?",
            Some(&detail),
            &["Cancel", "Close pane"],
            cx,
        );
        self.ending = true;
        cx.notify();
        cx.spawn_in(window, async move |view, cx| {
            let agreed = answer.await.ok() == Some(1);
            let _ = view.update_in(cx, |this, window, cx| {
                // Reconnect replaces the port and resets the prompt state.
                if !target.is_same_port(this) {
                    return;
                }
                this.ending = false;
                if agreed
                    && this.pane_state(&target).is_some_and(|current| {
                        current.dead == state.dead
                            && (current.pane_count == 1) == (state.pane_count == 1)
                    })
                {
                    this.close_pane(&target, window, cx);
                } else {
                    if agreed && !this.ended {
                        this.status = "The tmux pane changed while confirmation was open.".into();
                    }
                    this.focus(window, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn close_pane(&mut self, target: &PaneTarget, window: &mut Window, cx: &App) {
        let viewed = self.active().is_some_and(|active| {
            active.id == target.window_id && self.location.pane(active) == target.pane_id
        });
        let result = self
            .port
            .borrow_mut()
            .command(|control| control.kill_pane(&target.pane_id));
        match result {
            Ok(()) if viewed => {
                self.layout_from_pane = Some(target.pane_id.clone());
                self.focus.focus(window);
            }
            Ok(()) => self.focus(window, cx),
            Err(reason) => self.status = reason,
        }
    }

    /// Simulates the control stream when the final pane exits.
    pub fn smoke_session_ended(&mut self, cx: &mut Context<Self>) {
        self.receive(super::Event::Output(b"%session-changed $0 Preview\n%exit\n".to_vec()), cx);
    }
}

fn pane_confirmation(id: &str, dead: bool, last: bool) -> String {
    let mut detail = format!("This closes pane {id}.");
    if !dead {
        detail.push_str(" Its running process stops.");
    }
    if last {
        detail.push_str(" This is the last pane in its window. The window also closes, and any session left without windows ends.");
    }
    detail
}

#[cfg(test)]
mod tests {
    use super::{Target, pane_confirmation};

    #[test]
    fn a_background_window_confirmation_keeps_its_original_target() {
        use crate::tmux_control::{Control, Update};

        let mut control = Control::new();
        control.feed(b"%begin 2 1 0\n%end 2 1 0\n%session-changed $0 scratch\n");
        control.snapshot().unwrap();
        let updates = control.feed(
            b"%begin 2 2 1\n$0|2|4:5|@0|0|1|80|24|0|%0|0|0|80|24|1|0|off|app\n$0|2|4:5|@12|1|0|80|24|0|%1|0|0|80|24|1|0|off|logs\n%end 2 2 1\n",
        );
        let Some(Update::Snapshot(mut model)) = updates.into_iter().next() else {
            panic!("missing layout");
        };
        assert_eq!(model.active_window_id, "@0");
        let target = Target::window(&model, "@12").unwrap();
        assert_eq!(
            target,
            Target::Window { id: "@12".into(), name: "logs".into() }
        );
        assert!(target.exists_in(&model));
        model.windows.retain(|window| window.id != "@12");
        assert!(!target.exists_in(&model));
        assert!(Target::window(&model, "@12").is_none());
        assert!(Target::window(&model, "@0").is_some());
    }

    #[test]
    fn closing_a_pane_reports_only_the_applicable_consequences() {
        assert_eq!(pane_confirmation("%4", true, false), "This closes pane %4.");
        let detail = pane_confirmation("%4", false, true);
        assert!(detail.contains("Its running process stops."));
        assert!(detail.contains("The window also closes"));
    }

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
