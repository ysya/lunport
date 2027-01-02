//! A request belongs to one terminal and disappears when that terminal resolves or closes it. Each is laid out as the web
//! interface's decision windows are: a header with the question's symbol and title, its context in a column that scrolls, the
//! answer under it and the buttons at the bottom, which stay in view however small the window or panel is.
use crate::i18n::{message, tr};
use crate::ai_request::reveal;
use crate::ui;
use gpui::{
    AnyElement, App, ClipboardItem, Context, Div, Entity, FontWeight, Hsla, SharedString,
    Subscription, Window, div, prelude::*, relative, rems,
};
use gpui_component::{
    ActiveTheme, Disableable, Sizable,
    button::{Button, ButtonCustomVariant, ButtonVariants},
    input::{Input, InputEvent, InputState},
};
use lunport_service::desktop_core::ai::{Asker as AiAsker, Unreviewed};
use lunport_service::desktop_core::terminal::{AuthRequest, HostKeyRequest, Prompt};
use std::time::{Duration, Instant};

pub fn secret_input(state: &Entity<InputState>) -> gpui::Div {
    copy_guard(div()).child(Input::new(state))
}

/// A secret's field: what is typed into it can be neither copied nor cut.
fn copy_guard(field: Div) -> Div {
    field
        .capture_action(|_: &gpui_component::input::Copy, _, cx| cx.stop_propagation())
        .capture_action(|_: &gpui_component::input::Cut, _, cx| cx.stop_propagation())
}

type Answer = Box<dyn Fn(&Prompt, Option<String>) -> Result<(), String>>;

/// The longest grant the form lets a person ask for, in minutes, and the longest justification.
const MAX_GRANT_MINUTES: u32 = 480;
const MAX_JUSTIFICATION_CHARS: usize = 512;
/// The justification's rows: two to start with, as the web form's field has, growing with what is typed up to a limit past
/// which it scrolls.
const JUSTIFICATION_ROWS: usize = 2;
const JUSTIFICATION_MAX_ROWS: usize = 8;

pub struct ApprovalView {
    prompt: Prompt,
    target: Option<String>,
    answer: Answer,
    input: Option<Entity<InputState>>,
    minutes: Option<Entity<InputState>>,
    arming: bool,
    armed: bool,
    sent: bool,
    /// Whether an answer that could not be handed over was cleared, which ends the question in this window.
    abandoned: bool,
    error: Option<String>,
    /// When an authentication question stops waiting for its answer.
    deadline: Option<Instant>,
    /// Whether a hidden answer is shown as it is typed.
    shown: bool,
    /// Whether the fingerprint was just copied.
    copied: bool,
    /// Whether the connection's identifiers are unfolded.
    details: bool,
    _watch: Vec<Subscription>,
}

impl ApprovalView {
    pub fn new(
        prompt: Prompt,
        answer: impl Fn(&Prompt, Option<String>) -> Result<(), String> + 'static,
    ) -> Self {
        // A server's question waits two minutes; a grant request is Lunport's own and waits five.
        let deadline = match &prompt {
            Prompt::Authentication(r) => {
                let cap = if r.grant.is_some() { 300_000 } else { 120_000 };
                Some(Instant::now() + Duration::from_millis(r.remaining_ms.min(cap)))
            }
            Prompt::HostKey(_) => None,
        };
        Self {
            prompt,
            target: None,
            answer: Box::new(answer),
            input: None,
            minutes: None,
            arming: false,
            armed: false,
            sent: false,
            abandoned: false,
            error: None,
            deadline,
            shown: false,
            copied: false,
            details: false,
            _watch: Vec::new(),
        }
    }

    fn remaining(&self) -> Option<Duration> {
        self.deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    fn expired(&self) -> bool {
        self.remaining().is_some_and(|left| left.is_zero())
    }

    fn submit(&mut self, accept: bool, cx: &mut Context<Self>) {
        if self.sent || (accept && (!self.armed || self.abandoned || self.expired())) {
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
                        // As Request stays off, Enter does nothing until both fields are acceptable.
                        let minutes = self
                            .minutes
                            .as_ref()
                            .and_then(|m| whole_minutes(&m.read(cx).value()));
                        let max = grant_max_minutes(grant.max_minutes);
                        if !minutes.is_some_and(|n| (1..=max).contains(&n))
                            || !justification_acceptable(&value)
                        {
                            return;
                        }
                        let minutes = minutes.unwrap_or_default();
                        Some(format!("{minutes}\n{}", value.trim()))
                    } else {
                        Some(value)
                    }
                }
            }
        };
        let question = matches!(self.prompt, Prompt::Authentication(_));
        if question {
            // Only the current input is handed over, and it is cleared first: an answer that fails is gone, not offered again.
            self.input = None;
            self.minutes = None;
        }
        match (self.answer)(&self.prompt, value) {
            Ok(()) => {
                self.sent = true;
                self.error = None;
            }
            // The error never repeats what was typed.
            Err(_) if question => {
                self.abandoned = true;
                self.error = Some(
                    tr("Could not submit this question. Input was cleared; start a fresh connection request.").into(),
                );
            }
            Err(e) => self.error = Some(e),
        }
        cx.notify();
    }

    /// Redraws the view as the justification changes, keeping it to the one line of at most 512 characters the broker accepts.
    fn watch_justification(
        &mut self,
        input: &Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self._watch.push(cx.subscribe_in(
            input,
            window,
            |_, input, event: &InputEvent, window, cx| {
                if let InputEvent::Change = event {
                    let value = input.read(cx).value().to_string();
                    let line = one_line(&value);
                    if line != value {
                        input.update(cx, |input, cx| {
                            input.set_value(line.clone(), window, cx);
                            // Setting the text puts the caret first; it goes back after what was typed.
                            let end = line.encode_utf16().count() as u32;
                            input.set_cursor_position(
                                gpui_component::input::Position::new(0, end),
                                window,
                                cx,
                            );
                        });
                    }
                    cx.notify();
                }
            },
        ));
    }

    /// Redraws the view as a field changes, and answers with Enter.
    fn watch(&mut self, input: &Entity<InputState>, window: &mut Window, cx: &mut Context<Self>) {
        self._watch.push(cx.subscribe_in(
            input,
            window,
            |this, _, event: &InputEvent, _, cx| match event {
                InputEvent::Change => cx.notify(),
                InputEvent::PressEnter { .. } => this.submit(true, cx),
                _ => {}
            },
        ));
    }

    /// Starts the moment after which the answer may be given, and for a question that expires, the clock its header shows.
    fn start_clock(&mut self, cx: &mut Context<Self>) {
        if self.arming {
            return;
        }
        self.arming = true;
        let ticks = self.deadline.is_some();
        cx.spawn(async move |view, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(700))
                .await;
            let _ = view.update(cx, |this, cx| {
                this.armed = true;
                cx.notify();
            });
            while ticks {
                cx.background_executor()
                    .timer(Duration::from_millis(250))
                    .await;
                let going = view.update(cx, |this, cx| {
                    cx.notify();
                    !this.expired()
                });
                if !matches!(going, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    fn copy(&mut self, fingerprint: String, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(fingerprint));
        self.copied = true;
        cx.notify();
        cx.spawn(async move |view, cx| {
            cx.background_executor().timer(Duration::from_secs(2)).await;
            let _ = view.update(cx, |this, cx| {
                this.copied = false;
                cx.notify();
            });
        })
        .detach();
    }
}

/// The longest grant the form offers: the entitlement's maximum when Privileged Access Manager said it, never above the form's own
/// limit.
fn grant_max_minutes(max: Option<u32>) -> u32 {
    max.unwrap_or(MAX_GRANT_MINUTES).min(MAX_GRANT_MINUTES)
}

/// A justification the broker accepts: something in it, one line, no control characters, at most 512 characters.
fn justification_acceptable(value: &str) -> bool {
    !value.trim().is_empty()
        && value.chars().count() <= MAX_JUSTIFICATION_CHARS
        && !value.chars().any(char::is_control)
}

/// A justification typed or pasted over several lines, as the one line the broker accepts, cut at the field's 512 characters.
fn one_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    let mut breaking = false;
    for c in text.chars() {
        if c == '\r' || c == '\n' {
            if !breaking {
                line.push(' ');
            }
            breaking = true;
        } else {
            line.push(c);
            breaking = false;
        }
    }
    line.chars().take(MAX_JUSTIFICATION_CHARS).collect()
}

/// A duration as the form takes it: whole minutes, written as digits only.
fn whole_minutes(text: &str) -> Option<u32> {
    let text = text.trim();
    if text.is_empty() || !text.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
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
    message("Asked by {0}, an AI client using Lunport AI access.", &[&reveal(&ai.client)])
}

/// What goes ahead without per-operation review once the person agrees in this window, in Auto-log. Nothing does in Ask mode or
/// after a verification.
fn unreviewed_note(ai: &AiAsker, window: AgreeingIn) -> Option<String> {
    let once = match window {
        AgreeingIn::HostKey => tr("once you trust this key"),
        AgreeingIn::Grant => tr("once the grant is active"),
        AgreeingIn::Question => tr("once you answer"),
    };
    Some(match ai.unreviewed? {
        Unreviewed::Tunnel => message("Auto-log is on: {0}, the tunnel the AI client asked for starts right away, without review.", &[&once]),
        Unreviewed::Database => message("Auto-log is on: {0}, the database the AI client asked for starts right away, without review.", &[&once]),
        Unreviewed::DatabaseQuery => message("Auto-log is on: {0}, the AI client's read-only database query runs without per-query review.", &[&once]),
        Unreviewed::Transfer => message("Auto-log is on: {0}, the AI client’s file transfer starts right away, without review.", &[&once]),
        Unreviewed::Command if window == AgreeingIn::Grant => {
            tr("Auto-log is on: while the grant lasts, the AI client’s commands run without per-command review.").into()
        }
        Unreviewed::Command => message("Auto-log is on: {0}, the AI client’s command runs right away, without per-command review.", &[&once]),
    })
}

/// When a saved key was pinned, as the changed-key and saved-key texts say it: the date and the time to the minute.
fn pinned_on(ms: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let Some(time) = lunport_service::desktop_core::activity::recorded_time(ms, now) else {
        return tr("an unknown date").into();
    };
    // `full` reads "Nov 15, 2023 6:13:00 AM GMT+1": the date, then the time without its seconds.
    let words: Vec<&str> = time.full.split(' ').collect();
    match words.as_slice() {
        [month, day, year, clock, half, ..] => {
            let clock = clock.rsplit_once(':').map_or(*clock, |(minutes, _)| minutes);
            format!("{month} {day} {year}, {clock} {half}")
        }
        _ => time.full,
    }
}

fn host_key_title(r: &HostKeyRequest) -> &'static str {
    if r.changed.is_some() {
        tr("Server identity changed")
    } else {
        tr("Verify server identity")
    }
}

fn host_key_body(r: &HostKeyRequest) -> String {
    if r.changed.is_some() {
        return tr("This key differs from the saved identity. The connection may be intercepted. Refuse unless you have verified why the server's key changed.").into();
    }
    // The library already has this very key (another device saved it, or this one before its approval lapsed): each device still
    // decides.
    if let Some(saved) = &r.saved {
        return message("This key matches the one saved in your library on {0}. Each device confirms a server key once before using it.", &[&pinned_on(saved.pinned_at_ms)]);
    }
    tr("This server is new to Lunport. Compare its fingerprint with a trusted source before connecting.").into()
}

fn host_key_endpoint(r: &HostKeyRequest) -> String {
    let host = if r.hostname.contains(':') && !r.hostname.starts_with('[') {
        format!("[{}]", r.hostname)
    } else {
        r.hostname.clone()
    };
    format!("{}:{}", reveal(&host), r.port)
}

fn auth_title(r: &AuthRequest) -> &'static str {
    if r.grant.is_some() {
        tr("Request a grant")
    } else if r.kind == "sudo" {
        tr("Sudo authorization")
    } else if r.database.is_some() {
        tr("Database sign-in")
    } else {
        tr("SSH authentication")
    }
}

fn answer_label(kind: &str) -> &'static str {
    match kind {
        "sudo" => tr("Sudo password"),
        "password" => tr("Password"),
        "passphrase" => tr("Key passphrase"),
        _ => tr("Authentication answer"),
    }
}

/// The time a question has left, as its header shows it.
fn time_left(left: Duration) -> String {
    let seconds = left.as_millis().div_ceil(1000) as u64;
    if seconds >= 60 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        format!("{seconds}s")
    }
}

/// The parts of a decision window, as the web interface's `DecisionLayout` draws them.
pub(crate) struct Decision {
    pub(crate) icon: &'static str,
    pub(crate) title: &'static str,
    pub(crate) description: Option<String>,
    pub(crate) meta: Option<String>,
    pub(crate) danger: bool,
    pub(crate) body: Vec<AnyElement>,
    pub(crate) response: Option<AnyElement>,
    pub(crate) actions: Vec<AnyElement>,
}

/// The web interface's inset of a decision window's content from its sides.
const DECISION_INSET: f32 = 1.333333;

/// A small window that asks one question: its header, its context in a column that scrolls, the answer and the buttons, which stay
/// in view.
pub(crate) fn decision_layout(id: &'static str, parts: Decision, cx: &App) -> gpui::Stateful<Div> {
    let theme = cx.theme();
    let (ground, line, symbol) = if parts.danger {
        (
            ui::mix(theme.danger, theme.group_box, 0.08),
            ui::mix(theme.danger, theme.border, 0.25),
            theme.danger,
        )
    } else {
        (theme.muted, theme.border, theme.muted_foreground)
    };
    let header = div()
        .flex_none()
        .flex()
        .items_center()
        .gap(rems(0.75))
        .pt(rems(1.1))
        .px(rems(DECISION_INSET))
        .pb(rems(0.85))
        .child(
            div()
                .size(rems(2.2))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .border_1()
                .border_color(line)
                .rounded(rems(0.55))
                .bg(ground)
                .child(ui::icon(parts.icon).size(rems(1.25)).text_color(symbol)),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .text_size(rems(1.))
                        .line_height(relative(1.4))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(parts.title),
                )
                .children(parts.description.map(|description| {
                    div()
                        .mt(rems(0.25))
                        .text_size(rems(0.75))
                        .line_height(relative(1.5))
                        .text_color(theme.muted_foreground)
                        .child(description)
                })),
        )
        .children(parts.meta.map(|meta| {
            div()
                .flex_none()
                .text_size(rems(0.75))
                .text_color(theme.muted_foreground)
                .child(meta)
        }));
    let body = div()
        .id(SharedString::from(format!("{id}-body")))
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(rems(0.85))
        .pt(rems(0.25))
        .px(rems(DECISION_INSET))
        .pb(rems(1.))
        .text_size(rems(0.85))
        .line_height(relative(1.5))
        .children(parts.body);
    div()
        .id(id)
        .size_full()
        .flex()
        .flex_col()
        .overflow_hidden()
        .bg(theme.background)
        .text_color(theme.foreground)
        .child(header)
        .child(body)
        // The answer stays in view under the question, which scrolls when it is longer than the window.
        .children(parts.response.map(|response| {
            div()
                .flex_none()
                .px(rems(DECISION_INSET))
                .pb(rems(0.85))
                .text_size(rems(0.75))
                .line_height(rems(1.))
                .child(response)
        }))
        .child(
            div()
                .flex_none()
                .flex()
                .flex_wrap()
                .justify_end()
                .gap(rems(0.5))
                .px(rems(DECISION_INSET))
                .py(rems(0.85))
                .border_t_1()
                .border_color(theme.border)
                .bg(theme.group_box)
                .children(parts.actions),
        )
}

/// A line of small text, as the windows' notes are set.
pub(crate) fn small(text: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .text_size(rems(0.75))
        .line_height(rems(1.))
        .text_color(color)
        .child(text.into())
}

/// Small text set loosely, as the explanations that are read whole are.
pub(crate) fn relaxed(text: impl Into<SharedString>, color: Hsla) -> Div {
    small(text, color).line_height(relative(1.625))
}

/// Exact text, such as an address or a fingerprint, in the small monospaced type.
pub(crate) fn exact(text: impl Into<SharedString>, color: Hsla, cx: &App) -> Div {
    div()
        .text_size(rems(0.75))
        .line_height(rems(1.))
        .font_family(ui::mono(cx))
        .text_color(color)
        .child(text.into())
}

/// The text size of the windows' fields. The web interface's question windows are narrower than its medium breakpoint, so their
/// fields keep the base size rather than the smaller one of wide forms.
const FIELD_TEXT: f32 = 1.;

/// The justification's field, set as the web form's text area: it wraps, and Enter answers instead of starting a new line.
fn justification_field(input: &Entity<InputState>, cx: &mut Context<ApprovalView>) -> Div {
    div()
        .capture_action(cx.listener(|this, _: &gpui_component::input::Enter, _, cx| {
            cx.stop_propagation();
            this.submit(true, cx);
        }))
        .child(
            Input::new(input)
                .text_size(rems(FIELD_TEXT))
                .line_height(rems(1.5))
                .px(rems(0.625))
                .py(rems(0.5))
                .rounded(rems(0.5)),
        )
}

/// A form's label, as the web interface's `Label` sets it.
fn label(text: &'static str) -> Div {
    div()
        .text_size(rems(0.875))
        .line_height(relative(1.))
        .font_weight(FontWeight::MEDIUM)
        .child(text)
}

/// Who asked and what then goes ahead unreviewed, when an AI client's request opened the window.
fn ai_section(ai: &AiAsker, window: AgreeingIn, cx: &App) -> AnyElement {
    let theme = cx.theme();
    div()
        .flex_none()
        .flex()
        .flex_col()
        .gap(rems(0.25))
        .child(relaxed(asked_by(ai), theme.muted_foreground))
        .children(
            unreviewed_note(ai, window)
                .map(|note| relaxed(note, theme.foreground).font_weight(FontWeight::MEDIUM)),
        )
        .into_any_element()
}

/// The destructive button kind: the danger colour on a tint of it.
fn destructive(cx: &App) -> ButtonCustomVariant {
    let danger = cx.theme().danger;
    ButtonCustomVariant::new(cx)
        .color(danger.opacity(0.2))
        .foreground(danger)
        .border(gpui::transparent_black())
        .hover(danger.opacity(0.3))
        .active(danger.opacity(0.3))
}

impl ApprovalView {
    fn host_key(&mut self, r: &HostKeyRequest, cx: &mut Context<Self>) -> Decision {
        let theme = cx.theme();
        let (muted, danger, foreground) = (theme.muted_foreground, theme.danger, theme.foreground);
        let changed = r.changed.is_some();
        let mut body = Vec::new();
        if let Some(target) = &self.target {
            body.push(small(target.clone(), muted).flex_none().into_any_element());
        }
        if changed {
            body.push(relaxed(host_key_body(r), danger).flex_none().into_any_element());
        }
        if let Some(ai) = &r.ai {
            body.push(ai_section(ai, AgreeingIn::HostKey, cx));
        }
        let server = format!(
            "{}{}",
            if r.user.is_empty() {
                String::new()
            } else {
                format!("{}@", reveal(&r.user))
            },
            host_key_endpoint(r)
        );
        body.push(
            div()
                .flex_none()
                .flex()
                .items_start()
                .justify_between()
                .gap(rems(1.))
                .child(
                    div()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(rems(0.25))
                        .child(small(tr("Server"), muted))
                        .child(exact(server, foreground, cx)),
                )
                .child(
                    div()
                        .flex_none()
                        .flex()
                        .flex_col()
                        .items_end()
                        .gap(rems(0.25))
                        .child(small(tr("Key type"), muted))
                        .child(exact(reveal(&r.algorithm), foreground, cx)),
                )
                .into_any_element(),
        );
        let fingerprint = r.fingerprint.clone();
        let copy = Button::new("copy-fingerprint")
            .ghost()
            .small()
            .size(rems(1.5))
            .icon(ui::icon(if self.copied { "check" } else { "copy" }).size(rems(0.75)))
            .tooltip(tr("Copy server fingerprint"))
            .on_click(cx.listener(move |this, _, _, cx| this.copy(fingerprint.clone(), cx)));
        let theme = cx.theme();
        body.push(
            div()
                .flex_none()
                .px(rems(0.75))
                .py(rems(0.5))
                .border_1()
                .border_color(if changed {
                    danger.opacity(0.3)
                } else {
                    theme.border
                })
                .rounded(rems(0.5))
                .bg(theme.muted.opacity(0.4))
                .child(
                    div()
                        .mb(rems(0.25))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(rems(0.5))
                        .child(
                            div()
                                .text_size(rems(0.75))
                                .font_weight(FontWeight::MEDIUM)
                                .child(if changed {
                                    tr("Presented fingerprint")
                                } else {
                                    tr("SHA-256 fingerprint")
                                }),
                        )
                        .child(copy),
                )
                .child(exact(reveal(&r.fingerprint), foreground, cx).line_height(relative(1.625)))
                .into_any_element(),
        );
        if let Some(old) = &r.changed {
            body.push(
                div()
                    .flex_none()
                    .flex()
                    .flex_col()
                    .gap(rems(0.25))
                    .child(
                        small(message("Saved fingerprint · {0}", &[&pinned_on(old.pinned_at_ms)]), muted)
                            .font_weight(FontWeight::MEDIUM),
                    )
                    .child(exact(reveal(&old.fingerprint), muted, cx))
                    .into_any_element(),
            );
        } else {
            body.push(relaxed(host_key_body(r), muted).flex_none().into_any_element());
        }
        let (refuse, trust) = if changed {
            (tr("Refuse"), tr("Accept new key"))
        } else {
            (tr("Cancel"), tr("Trust this key"))
        };
        let trust = ui::small_button("answer-prompt", None, trust)
            .disabled(!self.armed || self.sent)
            .on_click(cx.listener(|this, _, _, cx| this.submit(true, cx)));
        Decision {
            icon: if changed { "shield-alert" } else { "key-round" },
            title: host_key_title(r),
            description: Some(reveal(&r.alias)),
            meta: None,
            danger: changed,
            body,
            response: None,
            actions: vec![
                ui::small_button("cancel-prompt", None, refuse)
                    .outline()
                    .disabled(self.sent)
                    .on_click(cx.listener(|this, _, _, cx| this.submit(false, cx)))
                    .into_any_element(),
                if changed {
                    trust.custom(destructive(cx)).into_any_element()
                } else {
                    trust.primary().into_any_element()
                },
            ],
        }
    }

    fn authentication(
        &mut self,
        r: &AuthRequest,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Decision {
        let expired = self.expired();
        if expired {
            // An expired question keeps nothing that was typed into it.
            self.input = None;
            self.minutes = None;
        }
        let inactive = expired || self.sent || self.abandoned;
        let grant = r.grant.as_ref();
        if !inactive && self.input.is_none() {
            let input = if let Some(grant) = grant {
                // The justification wraps, so that a long one is read whole before it is sent; it stays one line.
                let initial = grant
                    .suggested
                    .as_ref()
                    .and_then(|s| s.justification.clone())
                    .or_else(|| grant.justification.clone())
                    .map(|text| one_line(&text))
                    .unwrap_or_default();
                let input = cx.new(|cx| {
                    InputState::new(window, cx)
                        .auto_grow(JUSTIFICATION_ROWS, JUSTIFICATION_MAX_ROWS)
                        .default_value(initial)
                });
                // The form opens on the justification, as the web form does; focus moves once this frame is drawn.
                let focused = input.clone();
                cx.defer_in(window, move |_, window, cx| {
                    focused.update(cx, |input, cx| input.focus(window, cx))
                });
                self.watch_justification(&input, window, cx);
                input
            } else {
                let masked = !r.echo;
                let input = cx.new(|cx| {
                    InputState::new(window, cx).masked(masked && !self.shown)
                });
                self.watch(&input, window, cx);
                input
            };
            self.input = Some(input);
        }
        if let Some(grant) = grant.filter(|_| !inactive && self.minutes.is_none()) {
            let minutes = grant
                .suggested
                .as_ref()
                .and_then(|s| s.minutes)
                .unwrap_or(grant.minutes);
            let input = cx.new(|cx| InputState::new(window, cx).default_value(minutes.to_string()));
            self.watch(&input, window, cx);
            self.minutes = Some(input);
        }
        let theme = cx.theme();
        let (muted, danger) = (theme.muted_foreground, theme.danger);
        let mut body = Vec::new();
        if let Some(ai) = &r.ai {
            let agreeing = if grant.is_some() {
                AgreeingIn::Grant
            } else {
                AgreeingIn::Question
            };
            body.push(ai_section(ai, agreeing, cx));
        }
        let hop_line = |user: &str, hostname: &str, port: u16| {
            format!("{}@{}:{port}", reveal(user), reveal(hostname))
        };
        let mut context = div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(rems(0.25))
            .text_size(rems(0.875))
            .line_height(rems(1.25))
            .children(self.target.clone().map(|target| small(target, muted)));
        if grant.is_some() {
            context = context.child(reveal(&r.text)).children(r.hop.as_ref().map(|hop| {
                exact(
                    format!("{} · {}", reveal(&hop.alias), hop_line(&hop.user, &hop.hostname, hop.port)),
                    muted,
                    cx,
                )
            }));
            body.push(context.into_any_element());
        } else {
            context = if let Some(database) = &r.database {
                context
                    .child(div().font_weight(FontWeight::MEDIUM).child(reveal(&database.name)))
                    .child(exact(
                        format!(
                            "{}{}",
                            reveal(&database.address),
                            database
                                .via
                                .as_ref()
                                .map(|via| format!(" via {}", reveal(via)))
                                .unwrap_or_default()
                        ),
                        muted,
                        cx,
                    ))
            } else if let Some(hop) = &r.hop {
                context
                    .child(div().font_weight(FontWeight::MEDIUM).child(reveal(&hop.alias)))
                    .child(exact(hop_line(&hop.user, &hop.hostname, hop.port), muted, cx))
            } else {
                context.child(tr("Server context: Unknown"))
            };
            body.push(context.into_any_element());
            // The server controls its prompt, while the verified destination above is supplied by the owner.
            body.push(
                div()
                    .flex_none()
                    .child(div().mb(rems(0.25)).text_color(muted).child(if r.kind == "sudo" {
                        tr("Sudo request").to_owned()
                    } else {
                        message("Server prompt · {0}", &[&reveal(&r.kind)])
                    }))
                    .child(reveal(&r.text))
                    .into_any_element(),
            );
        }
        let details = self.details;
        body.push(
            div()
                .flex_none()
                .text_size(rems(0.75))
                .text_color(muted)
                .child(
                    div()
                        .id("connection-details")
                        .flex()
                        .items_center()
                        .gap(rems(0.25))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.details = !this.details;
                            cx.notify();
                        }))
                        .child(
                            ui::icon(if details { "chevron-down" } else { "chevron-right" })
                                .size(rems(0.75)),
                        )
                        .child(tr("Connection details")),
                )
                .when(details, |section| {
                    section.child(
                        div()
                            .mt(rems(0.5))
                            .flex()
                            .flex_col()
                            .gap(rems(0.25))
                            .child(exact(message("Request: {0}", &[&reveal(&r.request_id)]), muted, cx))
                            .child(exact(message("Question: {0}", &[&reveal(&r.id)]), muted, cx))
                            .children(r.hop.as_ref().map(|hop| {
                                exact(message("Host ID: {0}", &[&reveal(&hop.host_id)]), muted, cx)
                            })),
                    )
                })
                .into_any_element(),
        );

        // What the person answers with, under the context, or what became of the question.
        let over = if expired {
            Some(small(tr("This question expired. Previous input was cleared. Start a fresh connection request to retry."), danger))
        } else if self.sent {
            Some(small(
                if grant.is_some() {
                    tr("Request sent. Lunport is requesting the grant…")
                } else {
                    tr("Answer cleared. Waiting for the server…")
                },
                muted,
            ))
        } else if self.abandoned {
            Some(small(tr("This answer was abandoned. Previous input was cleared. Start a fresh connection request to retry."), danger))
        } else {
            None
        };
        let mut response = div().flex().flex_col().gap(rems(0.5));
        let mut ready = !inactive;
        if let Some(over) = over {
            response = response.child(over);
        } else if let (Some(grant), Some(input), Some(minutes)) = (grant, &self.input, &self.minutes) {
            let justification = input.read(cx).value().to_string();
            let length = minutes.read(cx).value().trim().to_owned();
            let max = grant_max_minutes(grant.max_minutes);
            ready = whole_minutes(&length).is_some_and(|n| (1..=max).contains(&n))
                && justification_acceptable(&justification);
            let suggested = grant.suggested.as_ref();
            let suggested_by = r.ai.as_ref().map(|ai| message("Suggested by {0}", &[&reveal(&ai.client)]));
            let justification_suggested = suggested_by.is_some()
                && suggested.and_then(|s| s.justification.as_deref()) == Some(justification.as_str());
            let minutes_suggested = suggested_by.is_some()
                && suggested.and_then(|s| s.minutes).map(|n| n.to_string()) == Some(length.clone());
            let remembered = grant.justification.clone();
            let offer_remembered = suggested.is_some_and(|s| s.justification.is_some())
                && remembered.as_ref().is_some_and(|r| *r != justification);
            let primary = cx.theme().primary;
            response = response
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(rems(0.25))
                        .child(label(tr("Justification")))
                        .child(justification_field(input, cx))
                        .when(justification_suggested, |field| {
                            field.child(small(suggested_by.clone().unwrap_or_default(), muted))
                        })
                        .when_some(remembered.filter(|_| offer_remembered), |field, remembered| {
                            let input = input.clone();
                            field.child(
                                div()
                                    .id("use-last-justification")
                                    .text_size(rems(0.75))
                                    .text_color(primary)
                                    .cursor_pointer()
                                    .hover(|link| link.underline())
                                    .on_click(cx.listener(move |_, _, window, cx| {
                                        input.update(cx, |input, cx| {
                                            input.set_value(one_line(&remembered), window, cx)
                                        });
                                        cx.notify();
                                    }))
                                    .child(tr("Use my last justification")),
                            )
                        }),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(rems(0.25))
                        .child(label(tr("Duration (minutes)")))
                        .child(Input::new(minutes).w(rems(7.)).h(rems(2.)).text_size(rems(FIELD_TEXT)))
                        .when(minutes_suggested, |field| {
                            field.child(small(suggested_by.clone().unwrap_or_default(), muted))
                        })
                        .when(suggested.is_some_and(|s| s.capped_from.is_some()), |field| {
                            field.child(small(
                                message("Capped at {0} minutes, the entitlement’s maximum.", &[&max]),
                                muted,
                            ))
                        })
                        .when(grant.max_minutes.is_none(), |field| {
                            field.child(small(
                                message("The entitlement’s maximum is unknown; Lunport allows up to {0} minutes.", &[&max]),
                                muted,
                            ))
                        }),
                )
                .child(small(
                    tr("Requested as you through Privileged Access Manager, for at most what the entitlement allows. The justification is kept for next time."),
                    muted,
                ));
        } else if let Some(input) = &self.input {
            let label_text = answer_label(&r.kind);
            let field = if !r.echo {
                copy_guard(div().flex_1().min_w_0())
                    .child(Input::new(input).h(rems(2.)).text_size(rems(FIELD_TEXT)))
                    .into_any_element()
            } else {
                Input::new(input)
                    .flex_1()
                    .h(rems(2.))
                    .text_size(rems(FIELD_TEXT))
                    .into_any_element()
            };
            let shown = self.shown;
            let reveal_button = (!r.echo).then(|| {
                let input = input.clone();
                Button::new("show-answer")
                    .outline()
                    .size(rems(2.))
                    .flex_none()
                    .icon(ui::icon(if shown { "eye-off" } else { "eye" }).size(rems(1.)))
                    .tooltip(if shown { tr("Hide answer") } else { tr("Show answer") })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.shown = !this.shown;
                        let masked = !this.shown;
                        input.update(cx, |input, cx| input.set_masked(masked, window, cx));
                        cx.notify();
                    }))
            });
            let hint = if r.database.is_some() {
                Some(tr("Lunport keeps this password until it quits. To save it, edit the database."))
            } else if r.kind == "password" {
                Some(tr("Used for this connection only. Save a password for this device in the host’s settings."))
            } else {
                None
            };
            response = response
                .child(label(label_text))
                .child(div().flex().gap(rems(0.5)).child(field).children(reveal_button))
                .children(hint.map(|hint| small(hint, muted)))
                .when(r.kind == "sudo", |response| {
                    response.child(small(
                        tr("Used for this sudo command only. Lunport does not save or share it with the AI client."),
                        muted,
                    ))
                });
        }
        let response = response.when_some(self.error.clone(), |response, error| {
            response.child(small(error, danger))
        });
        let submit = if self.sent {
            if grant.is_some() { tr("Requesting…") } else { tr("Sending…") }
        } else if grant.is_some() {
            tr("Request")
        } else {
            tr("Submit")
        };
        Decision {
            icon: if grant.is_some() { "shield-check" } else { "key-round" },
            title: auth_title(r),
            description: None,
            meta: self.remaining().map(time_left),
            danger: false,
            body,
            response: Some(response.into_any_element()),
            actions: vec![
                ui::button("cancel-prompt", None, tr("Cancel"))
                    .outline()
                    .disabled(self.sent)
                    .on_click(cx.listener(|this, _, _, cx| this.submit(false, cx)))
                    .into_any_element(),
                ui::button("answer-prompt", None, submit)
                    .primary()
                    .disabled(!self.armed || !ready)
                    .on_click(cx.listener(|this, _, _, cx| this.submit(true, cx)))
                    .into_any_element(),
            ],
        }
    }
}

impl Render for ApprovalView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.start_clock(cx);
        let parts = match self.prompt.clone() {
            Prompt::HostKey(r) => self.host_key(&r, cx),
            Prompt::Authentication(r) => self.authentication(&r, window, cx),
        };
        decision_layout("ssh-verification", parts, cx)
    }
}

/// Leave room to compare the saved and presented fingerprints before making a trust decision.
fn window_size(prompt: &Prompt) -> gpui::Size<gpui::Pixels> {
    let (width, height) = match prompt {
        Prompt::HostKey(r) if r.ai.is_some() => (540., 540.),
        Prompt::HostKey(r) if r.changed.is_some() => (540., 440.),
        Prompt::HostKey(_) => (520., 360.),
        Prompt::Authentication(r) if r.grant.is_some() => (520., 500.),
        Prompt::Authentication(_) => (480., 360.),
    };
    gpui::size(gpui::px(width), gpui::px(height))
}

/// Opens a question of a connection that was started in Lunport, and brings Lunport forward for it.
pub(crate) fn open_window(
    target: Option<String>,
    prompt: Prompt,
    answer: impl Fn(&Prompt, Option<String>) -> Result<(), String> + 'static,
    cx: &mut App,
) -> Result<gpui::AnyWindowHandle, String> {
    let handle = open(target, prompt, answer, |_| {}, false, cx)?;
    cx.activate(true);
    Ok(handle)
}

/// Opens a question of a connection that a program outside Lunport started: only the question comes forward.
pub(crate) fn open_outside(
    prompt: Prompt,
    answer: impl Fn(&Prompt, Option<String>) -> Result<(), String> + 'static,
    cx: &mut App,
) -> Result<gpui::AnyWindowHandle, String> {
    let handle = open(None, prompt, answer, |_| {}, true, cx)?;
    crate::system::question::present(handle, cx);
    Ok(handle)
}

/// Opens the window of one question. `prepare` sees the view before it is first drawn. `outside` opens it for a person who
/// works in another application.
fn open(
    target: Option<String>,
    prompt: Prompt,
    answer: impl Fn(&Prompt, Option<String>) -> Result<(), String> + 'static,
    prepare: impl FnOnce(&mut ApprovalView) + 'static,
    outside: bool,
    cx: &mut App,
) -> Result<gpui::AnyWindowHandle, String> {
    let title = match &prompt {
        Prompt::HostKey(_) => "Lunport",
        Prompt::Authentication(_) => tr("Lunport — Authentication"),
    };
    let answer = std::rc::Rc::new(answer);
    let dismiss = answer.clone();
    let current = prompt.clone();
    let reject = (answer.clone(), prompt.clone());
    let bounds = gpui::Bounds::centered(None, window_size(&prompt), cx);
    let opened = cx.open_window(
        gpui::WindowOptions {
            window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
            window_min_size: Some(gpui::size(gpui::px(400.), gpui::px(300.))),
            titlebar: Some(gpui::TitlebarOptions {
                title: Some(title.into()),
                ..Default::default()
            }),
            kind: if outside { crate::system::question::kind() } else { gpui::WindowKind::Normal },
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
                prepare(&mut view);
                view
            });
            cx.new(|cx| gpui_component::Root::new(view, window, cx))
        },
    );
    match opened {
        Ok(handle) => Ok(handle.into()),
        Err(e) => {
            let _ = reject.0(&reject.1, None);
            Err(e.to_string())
        }
    }
}

/// One of the windows that ask the person a question, in the state the preview names after `ask-`, with a made-up question whose
/// answer goes nowhere.
#[cfg(debug_assertions)]
pub(crate) fn preview(state: &str, cx: &mut App) {
    use serde_json::json;
    const FINGERPRINT: &str = "SHA256:7Qm3e2Vb9yXo1KcN4tLwZpF8sRj6uHaDgE0iT5vBnCk";
    const EARLIER: &str = "SHA256:Lr4dP0sWq8ZbX2nV6yKmT1cF9hJ3gA5eU7oI0uYtRsE";
    // A key pinned on Nov 14, 2023.
    const PINNED: u64 = 1_700_000_000_000;
    let ai = json!({ "client": "claude → node", "unreviewed": "command" });
    let hop = json!({ "host_id": "00000000000000a1", "alias": "web-1", "hostname": "web-1.example.com", "user": "frank_example_com", "port": 22 });
    let host_key = |changed: bool, saved: bool, ai: Option<&serde_json::Value>| {
        let request: HostKeyRequest = serde_json::from_value(json!({
            "user": "frank_example_com", "id": "preview-host-key", "alias": "web-1", "hostname": "web-1.example.com", "port": 22,
            "algorithm": "ssh-ed25519", "fingerprint": FINGERPRINT,
            "changed": changed.then(|| json!({ "fingerprint": EARLIER, "pinned_at_ms": PINNED })),
            "saved": saved.then(|| json!({ "fingerprint": FINGERPRINT, "pinned_at_ms": PINNED })),
            "ai": ai,
        }))
        .expect("a host key question");
        Prompt::HostKey(request)
    };
    let question = |kind: &str, text: &str, echo: bool, extra: serde_json::Value| {
        let mut request = json!({
            "id": "preview-question", "request_id": "preview-connection", "hop": hop, "kind": kind, "text": text, "echo": echo,
            "remaining_ms": 90_000, "grant": null, "ai": null,
        });
        if let (Some(request), Some(extra)) = (request.as_object_mut(), extra.as_object()) {
            request.extend(extra.clone());
        }
        let request: AuthRequest = serde_json::from_value(request).expect("an authentication question");
        Prompt::Authentication(request)
    };
    let password = "Password for frank_example_com@web-1.example.com: ";
    let grant = |suggested: serde_json::Value, ai: serde_json::Value| {
        question(
            "grant",
            "No active Privileged Access Manager grant for prod-ssh-access on acme-prod-123456.",
            true,
            json!({
                "grant": {
                    "project": "acme-prod-123456", "entitlement": "prod-ssh-access", "minutes": 60,
                    "justification": "Rotate the web-1 TLS certificate", "max_minutes": 120, "suggested": suggested,
                },
                "ai": ai, "remaining_ms": 300_000,
            }),
        )
    };
    let mut error = None;
    let prompt = match state {
        "hostkey" => host_key(false, false, None),
        "hostkey-changed" => host_key(true, false, None),
        "hostkey-saved" => host_key(false, true, None),
        "hostkey-ai" => host_key(true, false, Some(&ai)),
        "password" | "authentication-expired" => question(
            "password",
            password,
            false,
            json!({ "remaining_ms": if state == "password" { 90_000 } else { 0 } }),
        ),
        // An answer that could not be handed over: the input is gone and the question ends here.
        "password-retry" => {
            error = Some(
                "Could not submit this question. Input was cleared; start a fresh connection request.".to_owned(),
            );
            question("password", password, false, json!({}))
        }
        // The grant form with a justification long enough to wrap.
        "grant-long" => question(
            "grant",
            "No active Privileged Access Manager grant for prod-ssh-access on acme-prod-123456.",
            true,
            json!({
                "grant": {
                    "project": "acme-prod-123456", "entitlement": "prod-ssh-access", "minutes": 60,
                    "justification": "Rotate the web-1 TLS certificate after the renewal job failed overnight, then confirm that the load balancer serves the new chain to every region",
                    "max_minutes": null, "suggested": null,
                },
                "remaining_ms": 300_000,
            }),
        ),
        "authentication" => question(
            "interactive",
            "Verification code from your authenticator app: ",
            true,
            json!({}),
        ),
        "authentication-ai" => question("password", password, false, json!({ "ai": ai })),
        "passphrase" => question(
            "passphrase",
            "Passphrase for key frank@laptop: ",
            false,
            json!({}),
        ),
        "sudo" => question(
            "sudo",
            "[sudo] password for frank_example_com: ",
            false,
            json!({ "ai": ai }),
        ),
        "database" => question(
            "password",
            "Password for orders on db.example.com:5432",
            false,
            json!({
                "sign_in_to": "database",
                "database": { "name": "orders", "address": "db.example.com:5432", "via": "web-1" },
            }),
        ),
        "grant" => grant(serde_json::Value::Null, serde_json::Value::Null),
        "grant-ai" => grant(
            json!({ "justification": "Investigate the failed deploy on web-1", "minutes": 120, "capped_from": 240 }),
            ai.clone(),
        ),
        // A terminal outside the app, the AI client's own request, the library migrations and the installation rename have windows
        // of their own.
        "connect" | "connect-once" | "connect-unknown" => return crate::connect_request::preview(state, cx),
        "ai-approval" | "ai-request" | "ai-request-allow" | "ai-request-auto-log-off" | "ai-request-inherited"
        | "ai-request-auto-log" | "ai-request-unknown" | "ai-sudo" | "ai-long-command" | "ai-sql" | "ai-transfer"
        | "ai-tunnel" | "ai-google-profile" | "ai-google-profile-change" => {
            return crate::ai_request::preview(state, cx);
        }
        migration if migration.starts_with("migration") => {
            return crate::identity::preview(migration, cx);
        }
        #[cfg(target_os = "macos")]
        sheet if sheet.starts_with("credential-permission") => {
            return crate::identity::preview_credential_permission(sheet, cx);
        }
        "workspace" | "workspace-landing" | "workspace-code" | "workspace-recovery-code" => {
            return crate::migration::preview(state, cx);
        }
        #[cfg(target_os = "macos")]
        "installation" => return crate::installation::preview(cx),
        _ => {
            eprintln!("No preview of {state} yet.");
            return;
        }
    };
    let outside = crate::system::question::preview_delay().is_some();
    match open(
        None,
        prompt,
        |_, _| Ok(()),
        move |view| {
            // A window in the background is seldom redrawn, so the preview's buttons start as they are once the question has
            // been on screen for a moment.
            view.armed = true;
            view.abandoned = error.is_some();
            view.error = error;
        },
        outside,
        cx,
    ) {
        Ok(handle) if outside => crate::system::question::present(handle, cx),
        // In front of the library window, so that it is drawn as it changes.
        Ok(handle) => {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
        }
        Err(error) => eprintln!("Could not open the preview of {state}: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_justification_stays_one_line_of_at_most_512_characters() {
        assert_eq!(
            one_line("Rotate\r\n\nthe certificate\non web-1"),
            "Rotate the certificate on web-1"
        );
        assert_eq!(one_line(&"a".repeat(600)).chars().count(), MAX_JUSTIFICATION_CHARS);
        assert!(justification_acceptable(&one_line("Investigate\nthe failed deploy")));
        assert!(!justification_acceptable("   "));
    }

    #[test]
    fn a_duration_is_whole_minutes_written_as_digits() {
        assert_eq!(whole_minutes(" 60 "), Some(60));
        assert_eq!(whole_minutes("1.5"), None);
        assert_eq!(whole_minutes("-5"), None);
        assert_eq!(whole_minutes("+5"), None);
        assert_eq!(whole_minutes(""), None);
        assert_eq!(grant_max_minutes(Some(120)), 120);
        assert_eq!(grant_max_minutes(None), MAX_GRANT_MINUTES);
    }
}
