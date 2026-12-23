//! The window that asks whether a terminal outside Lunport may open the session it asked for. Any program of the person's account can
//! run `lunport connect`, so the answer is given here and never in the terminal that asks. It is laid out as the other decision
//! windows are.
use crate::i18n::tr;
use crate::ai_request::reveal;
use crate::approval::{Decision, decision_layout, exact, relaxed, small};
use crate::ui;
use gpui::{AnyWindowHandle, App, Context, FontWeight, Window, div, prelude::*, rems};
use gpui_component::{ActiveTheme, Disableable, button::ButtonVariants};
use lunport_service::desktop_core::human_cli::{ConnectAnswer, ConnectRequest};
use std::rc::Rc;
use std::time::Duration;

type Answer = Rc<dyn Fn(ConnectAnswer) -> Result<(), String>>;

pub(crate) struct ConnectView {
    request: ConnectRequest,
    answer: Answer,
    arming: bool,
    /// Whether the window has been on screen long enough for a press to be meant.
    armed: bool,
    sent: bool,
    error: Option<String>,
}

impl ConnectView {
    fn submit(&mut self, answer: ConnectAnswer, cx: &mut Context<Self>) {
        if self.sent || (answer != ConnectAnswer::Deny && !self.armed) {
            return;
        }
        match (self.answer)(answer) {
            Ok(()) => self.sent = true,
            Err(error) => self.error = Some(error),
        }
        cx.notify();
    }

    /// The buttons that allow start disabled, as the other decision windows' do: a window that opens under a key press or a click
    /// meant for something else is not answered by it.
    fn start_clock(&mut self, cx: &mut Context<Self>) {
        if self.arming {
            return;
        }
        self.arming = true;
        cx.spawn(async move |view, cx| {
            cx.background_executor().timer(Duration::from_millis(700)).await;
            let _ = view.update(cx, |this, cx| {
                this.armed = true;
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for ConnectView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.start_clock(cx);
        let theme = cx.theme();
        let (muted, foreground, danger) = (theme.muted_foreground, theme.foreground, theme.danger);
        let request = &self.request;
        let field = |name: &'static str, value: String, cx: &App| {
            div().min_w_0().flex().flex_col().gap(rems(0.25)).child(small(name, muted)).child(exact(value, foreground, cx))
        };
        let mut body = vec![
            relaxed(
                tr("A terminal outside Lunport asks to open a session on this host. Allow it only if you ran lunport connect yourself."),
                muted,
            )
            .flex_none()
            .into_any_element(),
            field(tr("Host"), endpoint(request), cx).flex_none().into_any_element(),
        ];
        if let Some(route) = route(request) {
            body.push(field(tr("Through"), route, cx).flex_none().into_any_element());
        }
        let note = note(request);
        body.push(
            div()
                .flex_none()
                .px(rems(0.75))
                .py(rems(0.5))
                .border_1()
                .border_color(theme.border)
                .rounded(rems(0.5))
                .bg(theme.muted.opacity(0.4))
                .flex()
                .flex_col()
                .gap(rems(0.25))
                .child(div().text_size(rems(0.75)).font_weight(FontWeight::MEDIUM).child(tr("Asked by")))
                .child(exact(who_asks(&request.requested_by), foreground, cx).line_height(gpui::relative(1.625)))
                .children(note.map(|note| relaxed(note, muted)))
                .into_any_element(),
        );
        let allow = |id: &'static str, label: &'static str, answer: ConnectAnswer, this: &Self, cx: &mut Context<Self>| {
            ui::small_button(id, None, label)
                .disabled(!this.armed || this.sent)
                .on_click(cx.listener(move |this, _, _, cx| this.submit(answer, cx)))
        };
        let mut actions = vec![
            ui::small_button("deny-connect", None, tr("Deny"))
                .outline()
                .disabled(self.sent)
                .on_click(cx.listener(|this, _, _, cx| this.submit(ConnectAnswer::Deny, cx)))
                .into_any_element(),
        ];
        if self.request.can_remember {
            actions.push(allow("allow-terminal", tr("Allow for this terminal"), ConnectAnswer::Terminal, self, cx).outline().into_any_element());
        }
        actions.push(allow("allow-once", tr("Allow once"), ConnectAnswer::Once, self, cx).primary().into_any_element());
        let parts = Decision {
            icon: "square-terminal",
            title: tr("Allow this terminal to connect?"),
            description: Some(reveal(&self.request.alias)),
            meta: None,
            danger: false,
            body,
            response: self.error.clone().map(|error| small(error, danger).into_any_element()),
            actions,
        };
        decision_layout("connect-request", parts, cx)
    }
}

/// What is said under who asks, when the question cannot be remembered for the terminal.
fn note(request: &ConnectRequest) -> Option<&'static str> {
    if request.requested_by.is_empty() {
        Some(tr("Lunport could not read which program runs the command."))
    } else if !request.can_remember {
        Some(tr("The command was not typed straight into a terminal's shell, so it can only be allowed once."))
    } else {
        None
    }
}

/// The window's size: tall enough for what this question shows, so that nothing of it has to be scrolled to.
fn window_size(request: &ConnectRequest) -> gpui::Size<gpui::Pixels> {
    let height = 320. + if request.route.is_empty() { 0. } else { 54. } + if note(request).is_some() { 52. } else { 0. };
    gpui::size(gpui::px(480.), gpui::px(height))
}

/// Opens the window of one question. Closing it refuses. `prepare` sees the view before it is first drawn. `outside` opens it
/// for a person who works in another application.
fn open(
    request: ConnectRequest,
    answer: impl Fn(ConnectAnswer) -> Result<(), String> + 'static,
    prepare: impl FnOnce(&mut ConnectView) + 'static,
    outside: bool,
    cx: &mut App,
) -> Result<AnyWindowHandle, String> {
    const TITLE: &str = "Lunport — Terminal connection";
    let answer: Answer = Rc::new(answer);
    let (dismiss, reject) = (answer.clone(), answer.clone());
    let bounds = gpui::Bounds::centered(None, window_size(&request), cx);
    let opened = cx.open_window(
        gpui::WindowOptions {
            window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
            window_min_size: Some(gpui::size(gpui::px(400.), gpui::px(300.))),
            titlebar: Some(gpui::TitlebarOptions { title: Some(tr(TITLE).into()), ..Default::default() }),
            kind: if outside { crate::system::question::kind() } else { gpui::WindowKind::Normal },
            ..crate::window_options()
        },
        move |window, cx| {
            window.set_window_title(tr(TITLE));
            crate::settings::watch_window(window);
            window.on_window_should_close(cx, move |_, _| {
                let _ = dismiss(ConnectAnswer::Deny);
                true
            });
            let view = cx.new(|_| {
                let mut view = ConnectView { request, answer, arming: false, armed: false, sent: false, error: None };
                prepare(&mut view);
                view
            });
            cx.new(|cx| gpui_component::Root::new(view, window, cx))
        },
    );
    match opened {
        Ok(handle) => Ok(handle.into()),
        Err(error) => {
            let _ = reject(ConnectAnswer::Deny);
            Err(error.to_string())
        }
    }
}

/// Opens the question in front of everything, and nothing else of Lunport with it: the person is waited for in a terminal
/// of another app.
pub(crate) fn open_window(
    request: ConnectRequest,
    answer: impl Fn(ConnectAnswer) -> Result<(), String> + 'static,
    cx: &mut App,
) -> Result<AnyWindowHandle, String> {
    let handle = open(request, answer, |_| {}, true, cx)?;
    crate::system::question::present(handle, cx);
    Ok(handle)
}

/// The window in the state the preview names, with a made-up question whose answer goes nowhere.
#[cfg(debug_assertions)]
pub(crate) fn preview(state: &str, cx: &mut App) {
    let typed = state == "connect";
    let request = ConnectRequest {
        id: "preview-connect".into(),
        alias: "web-1".into(),
        user: "frank".into(),
        hostname: "web-1.example.com".into(),
        port: 22,
        route: if typed { Vec::new() } else { vec!["bastion".into()] },
        requested_by: match state {
            "connect" => vec!["iTerm".into(), "zsh".into()],
            "connect-once" => vec!["iTerm".into(), "zsh".into(), "node".into(), "zsh".into()],
            _ => Vec::new(),
        },
        can_remember: typed,
    };
    // A window in the background is seldom redrawn, so the preview's buttons start as they are once the question has been on
    // screen for a moment.
    let outside = crate::system::question::preview_delay().is_some();
    match open(request, |_| Ok(()), |view| view.armed = true, outside, cx) {
        Ok(handle) if outside => crate::system::question::present(handle, cx),
        Ok(handle) => {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
        }
        Err(error) => eprintln!("Could not open the preview of {state}: {error}"),
    }
}

/// The programs the command came through, the outermost first, as one line.
fn who_asks(requested_by: &[String]) -> String {
    if requested_by.is_empty() {
        return tr("Unknown program").into();
    }
    requested_by.iter().map(|name| reveal(name)).collect::<Vec<_>>().join(" › ")
}

/// Where the session would go: the account and the server's address.
fn endpoint(request: &ConnectRequest) -> String {
    let host = if request.hostname.contains(':') && !request.hostname.starts_with('[') {
        format!("[{}]", request.hostname)
    } else {
        request.hostname.clone()
    };
    let account = if request.user.is_empty() { String::new() } else { format!("{}@", reveal(&request.user)) };
    format!("{account}{}:{}", reveal(&host), request.port)
}

/// The jump hosts in front of the host, in the order they are connected, when there are any.
fn route(request: &ConnectRequest) -> Option<String> {
    (!request.route.is_empty()).then(|| request.route.iter().map(|jump| reveal(jump)).collect::<Vec<_>>().join(" › "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(requested_by: &[&str]) -> String {
        who_asks(&requested_by.iter().map(|name| name.to_string()).collect::<Vec<_>>())
    }

    fn web() -> ConnectRequest {
        ConnectRequest { alias: "web-1".into(), user: "frank".into(), hostname: "web-1.example.com".into(), port: 22, ..Default::default() }
    }

    #[test]
    fn who_asks_is_shown_outermost_first_or_as_unknown() {
        assert_eq!(asked(&["iTerm", "zsh"]), "iTerm › zsh");
        assert_eq!(asked(&["kitty"]), "kitty");
        assert_eq!(asked(&[]), "Unknown program");
    }

    #[test]
    fn names_with_hidden_characters_are_shown_revealed() {
        assert_eq!(asked(&["Ter\u{202E}lanim", "zsh"]), "Ter⟨U+202E⟩lanim › zsh");
        let disguised = ConnectRequest { user: "fr\u{200B}ank".into(), hostname: "web-1.example.com\nexample.org".into(), route: vec!["bas\u{202E}tion".into()], ..web() };
        assert_eq!(endpoint(&disguised), "fr⟨U+200B⟩ank@web-1.example.com⟨U+000A⟩example.org:22");
        assert_eq!(route(&disguised).as_deref(), Some("bas⟨U+202E⟩tion"));
    }

    #[test]
    fn the_endpoint_and_route_read_as_one_line_each() {
        assert_eq!(endpoint(&web()), "frank@web-1.example.com:22");
        assert_eq!(endpoint(&ConnectRequest { user: String::new(), ..web() }), "web-1.example.com:22");
        assert_eq!(endpoint(&ConnectRequest { hostname: "2001:db8::1".into(), port: 2222, ..web() }), "frank@[2001:db8::1]:2222");
        assert_eq!(route(&web()), None);
        assert_eq!(route(&ConnectRequest { route: vec!["bastion".into(), "inner".into()], ..web() }).as_deref(), Some("bastion › inner"));
    }
}
