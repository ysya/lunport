//! A request belongs to one terminal and disappears when that terminal resolves or closes it.
use gpui::{App, ClipboardItem, Context, Entity, Window, div, prelude::*, rgb};
use gpui_component::{
    Disableable,
    button::Button,
    input::{Input, InputState},
};
use lunport_service::desktop_core::terminal::Prompt;
use lunport_service::desktop_core::ai::{Asker as AiAsker, Unreviewed};
use std::time::Duration;

pub fn secret_input(state: &Entity<InputState>) -> gpui::Div {
    div()
        .capture_action(|_: &gpui_component::input::Copy, _, cx| cx.stop_propagation())
        .capture_action(|_: &gpui_component::input::Cut, _, cx| cx.stop_propagation())
        .child(Input::new(state))
}

type Answer = Box<dyn Fn(&Prompt, Option<String>) -> Result<(), String>>;

pub struct ApprovalView {
    prompt: Prompt,
    target: Option<String>,
    answer: Answer,
    input: Option<Entity<InputState>>,
    minutes: Option<Entity<InputState>>,
    arming: bool,
    armed: bool,
    sent: bool,
    error: Option<String>,
}

impl ApprovalView {
    pub fn new(
        prompt: Prompt,
        answer: impl Fn(&Prompt, Option<String>) -> Result<(), String> + 'static,
    ) -> Self {
        Self {
            prompt,
            target: None,
            answer: Box::new(answer),
            input: None,
            minutes: None,
            arming: false,
            armed: false,
            sent: false,
            error: None,
        }
    }

    fn submit(&mut self, accept: bool, cx: &mut Context<Self>) {
        if self.sent || (accept && !self.armed) {
            return;
        }
        let value = if !accept {
            None
        } else {
            match &self.prompt {
                Prompt::HostKey(r) => Some(r.fingerprint.clone()),
                Prompt::Authentication(r) => {
                    let Some(input) = self.input.as_ref() else {
                        return;
                    };
                    let value = input.read(cx).value().to_string();
                    if let Some(grant) = &r.grant {
                        let minutes = self
                            .minutes
                            .as_ref()
                            .and_then(|m| m.read(cx).value().trim().parse::<u32>().ok());
                        let max = grant.max_minutes.unwrap_or(480).min(480);
                        let Some(minutes) = minutes.filter(|n| (1..=max).contains(n)) else {
                            self.error = Some(format!("Enter a duration of 1–{max} minutes."));
                            cx.notify();
                            return;
                        };
                        if value.trim().is_empty()
                            || value.chars().count() > 512
                            || value.chars().any(char::is_control)
                        {
                            self.error = Some(
                                "Enter a one-line justification of up to 512 characters.".into(),
                            );
                            cx.notify();
                            return;
                        }
                        Some(format!("{minutes}\n{}", value.trim()))
                    } else {
                        Some(value)
                    }
                }
            }
        };
        match (self.answer)(&self.prompt, value) {
            Ok(()) => {
                self.sent = true;
                self.input = None;
                self.minutes = None;
                self.error = None;
            }
            Err(e) => self.error = Some(e),
        }
        cx.notify();
    }
}

/// Which window the person agrees in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AgreeingIn {
    HostKey,
    Grant,
    Question,
}

/// Who asked, when an AI client's request opened the window: the client as the owner observed it.
fn asked_by(ai: &AiAsker) -> String {
    format!(
        "Asked by {}, an AI client using Lunport AI access.",
        crate::ai_request::reveal(&ai.client)
    )
}

/// What goes ahead without per-operation review once the person agrees in this window, in Auto-log. Nothing does in Ask mode or
/// after a verification.
fn unreviewed_note(ai: &AiAsker, window: AgreeingIn) -> Option<String> {
    let once = match window {
        AgreeingIn::HostKey => "once you trust this key",
        AgreeingIn::Grant => "once the grant is active",
        AgreeingIn::Question => "once you answer",
    };
    Some(match ai.unreviewed? {
        Unreviewed::Tunnel => format!("Auto-log is on: {once}, the tunnel the AI client asked for starts right away, without review."),
        Unreviewed::Database => format!("Auto-log is on: {once}, the database the AI client asked for starts right away, without review."),
        Unreviewed::DatabaseQuery => format!("Auto-log is on: {once}, the AI client's read-only database query runs without per-query review."),
        Unreviewed::Transfer => format!("Auto-log is on: {once}, the AI client’s file transfer starts right away, without review."),
        Unreviewed::Command if window == AgreeingIn::Grant => {
            "Auto-log is on: while the grant lasts, the AI client’s commands run without per-command review.".into()
        }
        Unreviewed::Command => format!("Auto-log is on: {once}, the AI client’s command runs right away, without per-command review."),
    })
}

// Make server and account labels unambiguous even when a record contains invisible characters.
fn identity(value: &str) -> String {
    value.escape_debug().to_string()
}

impl Render for ApprovalView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.arming {
            self.arming = true;
            cx.spawn(async move |view, cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(700))
                    .await;
                let _ = view.update(cx, |this, cx| {
                    this.armed = true;
                    cx.notify();
                });
            })
            .detach();
        }
        let mut panel = div()
            .id("ssh-verification")
            .size_full()
            .overflow_y_scroll()
            .p_3()
            .bg(rgb(crate::settings::palette(cx).surface))
            .flex()
            .flex_col()
            .gap_2();
        if let Some(target) = &self.target {
            panel = panel.child(div().text_sm().child(target.clone()));
        }
        let label = match &self.prompt {
            Prompt::HostKey(r) => {
                panel = panel
                    .child(div().text_lg().child(if r.changed.is_some() {
                        "SSH host key changed"
                    } else {
                        "Verify SSH host key"
                    }))
                    .when_some(r.ai.as_ref(), |panel, ai| {
                        panel
                            .child(asked_by(ai))
                            .when_some(unreviewed_note(ai, AgreeingIn::HostKey), |panel, note| {
                                panel.child(div().font_weight(gpui::FontWeight::MEDIUM).child(note))
                            })
                    })
                    .child(format!(
                        "{} · {}@{}:{}",
                        identity(&r.alias),
                        identity(&r.user),
                        identity(&r.hostname),
                        r.port
                    ))
                    .child(format!(
                        "{} · {}",
                        identity(&r.algorithm),
                        identity(&r.fingerprint)
                    ));
                let fingerprint = r.fingerprint.clone();
                panel = panel.child(
                    div().child(
                        Button::new("copy-fingerprint")
                            .label("Copy fingerprint")
                            .on_click(move |_, _, cx: &mut App| {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    fingerprint.clone(),
                                ))
                            }),
                    ),
                );
                if let Some(old) = &r.changed {
                    panel = panel
                        .child(format!(
                            "Saved fingerprint · {}",
                            identity(&old.fingerprint)
                        ))
                        .child(
                            "Confirm the replacement fingerprint with the server administrator.",
                        );
                    "Accept new key"
                } else {
                    panel = panel.child(if r.saved.is_some() {
                        "This key matches the library. Confirm its fingerprint on this device."
                    } else {
                        "Verify the fingerprint through a trusted channel before connecting."
                    });
                    "Trust this key"
                }
            }
            Prompt::Authentication(r) => {
                let grant = r.grant.as_ref();
                panel = panel.child(div().text_lg().child(if grant.is_some() {
                    "Request temporary access"
                } else {
                    "SSH authentication"
                }));
                if let Some(ai) = &r.ai {
                    let agreeing = if grant.is_some() {
                        AgreeingIn::Grant
                    } else {
                        AgreeingIn::Question
                    };
                    panel = panel.child(asked_by(ai)).when_some(
                        unreviewed_note(ai, agreeing),
                        |panel, note| {
                            panel.child(div().font_weight(gpui::FontWeight::MEDIUM).child(note))
                        },
                    );
                }
                if let Some(database) = &r.database {
                    panel = panel.child(format!(
                        "Database {} · {}{}",
                        identity(&database.name),
                        identity(&database.address),
                        database
                            .via
                            .as_ref()
                            .map(|host| format!(" · through {}", identity(host)))
                            .unwrap_or_default()
                    ));
                }
                if let Some(hop) = &r.hop {
                    panel = panel.child(format!(
                        "{} · {}@{}:{}",
                        identity(&hop.alias),
                        identity(&hop.user),
                        identity(&hop.hostname),
                        hop.port
                    ));
                }
                if let Some(grant) = grant {
                    panel = panel.child(format!(
                        "{} · {}",
                        identity(&grant.project),
                        identity(&grant.entitlement)
                    ));
                }
                if !self.sent {
                    let input = self.input.get_or_insert_with(|| {
                        cx.new(|cx| {
                            InputState::new(window, cx)
                                .masked(!r.echo && grant.is_none())
                                .default_value(
                                    grant
                                        .and_then(|g| g.justification.clone())
                                        .unwrap_or_default(),
                                )
                                .placeholder(if grant.is_some() {
                                    "Justification"
                                } else {
                                    "Answer"
                                })
                        })
                    });
                    if let Some(grant) = grant {
                        let minutes = self.minutes.get_or_insert_with(|| {
                            cx.new(|cx| {
                                InputState::new(window, cx).default_value(grant.minutes.to_string())
                            })
                        });
                        panel = panel
                            .child("Duration in minutes")
                            .child(Input::new(minutes));
                    }
                    // The server controls its prompt, while the verified destination above is supplied by the owner.
                    panel = panel.child(div().text_sm().child(r.text.clone())).child(
                        if !r.echo && grant.is_none() {
                            secret_input(input).into_any_element()
                        } else {
                            Input::new(input).into_any_element()
                        },
                    );
                }
                if grant.is_some() {
                    "Request grant"
                } else {
                    "Submit"
                }
            }
        };
        panel
            .when_some(self.error.clone(), |p, e| {
                p.child(
                    div()
                        .text_color(rgb(crate::settings::palette(cx).error))
                        .child(e),
                )
            })
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("cancel-prompt")
                            .label("Cancel")
                            .disabled(self.sent)
                            .on_click(cx.listener(|this, _, _, cx| this.submit(false, cx))),
                    )
                    .child(
                        Button::new("answer-prompt")
                            .label(label)
                            .disabled(!self.armed || self.sent)
                            .on_click(cx.listener(|this, _, _, cx| this.submit(true, cx))),
                    ),
            )
    }
}

pub(crate) fn open_window(
    title: &'static str,
    target: Option<String>,
    prompt: Prompt,
    answer: impl Fn(&Prompt, Option<String>) -> Result<(), String> + 'static,
    cx: &mut App,
) -> Result<gpui::AnyWindowHandle, String> {
    let answer = std::rc::Rc::new(answer);
    let dismiss = answer.clone();
    let current = prompt.clone();
    let reject = (answer.clone(), prompt.clone());
    let bounds = gpui::Bounds::centered(None, gpui::size(gpui::px(560.), gpui::px(430.)), cx);
    let opened = cx.open_window(
        gpui::WindowOptions {
            window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
            window_min_size: Some(gpui::size(gpui::px(400.), gpui::px(300.))),
            titlebar: Some(gpui::TitlebarOptions {
                title: Some(title.into()),
                ..Default::default()
            }),
            ..crate::window_options()
        },
        move |window, cx| {
            window.set_window_title(title);
            crate::settings::watch_window(window);
            window.on_window_should_close(cx, move |_, _| {
                let _ = dismiss(&current, None);
                true
            });
            let view = cx.new(|_| {
                let mut view = ApprovalView::new(prompt, move |p, v| answer(p, v));
                view.target = target;
                view
            });
            cx.new(|cx| gpui_component::Root::new(view, window, cx))
        },
    );
    match opened {
        Ok(handle) => {
            cx.activate(true);
            Ok(handle.into())
        }
        Err(e) => {
            let _ = reject.0(&reject.1, None);
            Err(e.to_string())
        }
    }
}

/// One of the windows that ask the person a question, in the state the preview names after `ask-`.
#[cfg(debug_assertions)]
pub(crate) fn preview(state: &str, _: &mut App) {
    eprintln!("No preview of {state} yet.");
}
