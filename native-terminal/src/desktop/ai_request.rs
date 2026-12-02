//! An AI client's request that waits for the person, reviewed as it was when its window opened. Only this window answers it.
use gpui::{AnyWindowHandle, App, Context, Global, Window, div, prelude::*, rgb};
use gpui_component::{Disableable, button::Button};
use lunport_service::desktop_core::{DesktopCore, ai::McpPendingRequest};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// How long a request waits before the owner withdraws it.
const EXPIRES_AFTER_MS: u64 = 120_000;

/// The window's words for one kind of request.
struct Words {
    title: &'static str,
    description: &'static str,
    button: &'static str,
    note: &'static str,
    /// What names the request's subject on the first line.
    subject: Subject,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Subject {
    /// A host that is not saved yet.
    NewHost,
    Host,
    Database,
}

const EDIT_DESCRIPTION: &str = "Review what would change before saving. Saving does not connect, trust a server key or change AI access. The MCP client cannot approve this request.";
const SAVE_NOTE: &str = "Only public connection information is saved. Passwords and private keys are not accepted. Requests expire after 120 seconds; changed settings require fresh approval.";
const TUNNEL_SAVE_NOTE: &str = "Tunnel rules hold no passwords or keys. Requests expire after 120 seconds; changed settings require fresh approval.";
const DATABASE_SAVE_NOTE: &str = "Saved databases hold no passwords: the port password stays in this computer's keychain. Requests expire after 120 seconds; changed settings require fresh approval.";
const COMMAND: Words = Words {
    title: "Allow this AI SSH command?",
    description: "Lunport will run this command once. Review the complete command and resolved target; the MCP client cannot approve it.",
    button: "Allow once",
    note: "Review pipes, redirects and nested shell syntax. Requests expire after 120 seconds; changed targets require fresh approval.",
    subject: Subject::Host,
};

fn words(kind: Option<&str>) -> Words {
    let host = |title, description, button, note| Words {
        title,
        description,
        button,
        note,
        subject: Subject::Host,
    };
    let database = |title, description, button, note| Words {
        title,
        description,
        button,
        note,
        subject: Subject::Database,
    };
    match kind {
        None => COMMAND,
        Some("update_host") => host("Change this SSH host?", EDIT_DESCRIPTION, "Save changes", SAVE_NOTE),
        Some("set_transport") => host("Change this host's transport?", EDIT_DESCRIPTION, "Save transport", SAVE_NOTE),
        Some("remove_transport") => host("Remove this host's transport?", EDIT_DESCRIPTION, "Remove transport", SAVE_NOTE),
        Some("create_tunnel") => host(
            "Add this tunnel?",
            "Review this tunnel and who could reach it before saving. Saving does not start it or connect. The MCP client cannot approve this request.",
            "Add tunnel",
            TUNNEL_SAVE_NOTE,
        ),
        Some("update_tunnel") => host(
            "Change this tunnel?",
            "Review what would change before saving. Saving does not start the tunnel or connect. The MCP client cannot approve this request.",
            "Save tunnel",
            TUNNEL_SAVE_NOTE,
        ),
        Some("delete_tunnel") => host(
            "Delete this tunnel?",
            "The saved tunnel is removed from this library. The MCP client cannot approve this request.",
            "Delete tunnel",
            "Devices that run this tunnel keep it running until it is stopped there. Requests expire after 120 seconds.",
        ),
        Some("start_tunnel") => host(
            "Start this tunnel?",
            "Lunport will open this port forward through the host below. It keeps running until you or the client stop it, or AI access to the host ends. The MCP client cannot approve this request.",
            "Start tunnel",
            "Check who can reach the listener before starting. Requests expire after 120 seconds; a changed route requires fresh approval.",
        ),
        Some("create_database") => database(
            "Add this database?",
            "Review this database before saving. Saving does not start it, request a grant or connect. The MCP client cannot approve this request.",
            "Add database",
            DATABASE_SAVE_NOTE,
        ),
        Some("update_database") => database(
            "Change this database?",
            "Review what would change before saving. Saving does not start the database or connect. The MCP client cannot approve this request.",
            "Save database",
            DATABASE_SAVE_NOTE,
        ),
        Some("delete_database") => database(
            "Delete this database?",
            "The saved database is removed from this library, with its port password on this computer. The MCP client cannot approve this request.",
            "Delete database",
            "Devices that run this database keep it running until it is stopped there. Requests expire after 120 seconds.",
        ),
        Some("delete_server_database") => database(
            "Delete this database?",
            "The saved connection is removed from this library, with its saved sign-in password. The MCP client cannot approve this request.",
            "Delete database",
            "Requests expire after 120 seconds.",
        ),
        Some("start_database") => database(
            "Start this database?",
            "Lunport will open this database's local port, requesting the grants it needs and connecting through its host. Apps still need the port password, which the MCP client never gets. The MCP client cannot approve this request.",
            "Start database",
            "Requests expire after 120 seconds; a changed database requires fresh approval.",
        ),
        Some("query_database") => database(
            "Run this SQL query?",
            "Lunport will run this SQL once, read-only, on the database. Review the full statement and database. The AI client cannot approve it.",
            "Run query",
            "SQL text is saved in AI activity. Query results are not logged. Requests expire after 120 seconds.",
        ),
        Some("execute_database") => database(
            "Execute this database write?",
            "Lunport will execute this SQL once on the database. Review the full statement and database. This confirmation is required in Ask and Auto-log modes.",
            "Execute SQL",
            "SQL text and outcome are saved in AI activity. A lost response may leave the write outcome uncertain; Lunport will not retry it.",
        ),
        Some("scp_upload") => host(
            "Upload this file?",
            "Lunport will copy the local file to this host. Review both paths; an existing remote file may be replaced.",
            "Upload file",
            "The AI client cannot approve this request. Requests expire after 120 seconds.",
        ),
        Some("scp_download") => host(
            "Download this file?",
            "Lunport will copy the remote file to this computer. Review both paths; an existing local file will not be replaced.",
            "Download file",
            "The AI client cannot approve this request. Requests expire after 120 seconds.",
        ),
        Some("sudo_exec") => host(
            "Run this sudo command?",
            "Lunport will run this shell text once as root with sudo after you approve it. If sudo asks for a password, enter it in Lunport's separate authorization window. The AI client cannot answer for you.",
            "Run with sudo",
            "Review the full command and target. Requests expire after 120 seconds; a changed route requires fresh approval.",
        ),
        // A kind this version does not know is worded as the most cautious record change.
        Some(_) => Words {
            title: "Add this SSH host?",
            description: "Review these connection settings before saving. A host in an already allowed Group inherits AI access. Saving does not connect or trust a server key. The MCP client cannot approve this request.",
            button: "Add host",
            note: SAVE_NOTE,
            subject: Subject::NewHost,
        },
    }
}

/// Text from outside Lunport on one line, with every character that could hide or reorder it written out.
pub(crate) fn reveal(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden = c.is_control()
            || matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}');
        if hidden {
            shown.push_str(&format!("⟨U+{:04X}⟩", c as u32));
        } else {
            shown.push(c);
        }
    }
    shown
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

struct RequestView {
    core: Arc<DesktopCore>,
    request: McpPendingRequest,
    ticking: bool,
    armed: bool,
    sent: bool,
    error: Option<String>,
}

impl RequestView {
    fn expired(&self) -> bool {
        now_ms() >= self.request.requested_at_ms.saturating_add(EXPIRES_AFTER_MS)
    }

    fn answer(&mut self, allow: bool, cx: &mut Context<Self>) {
        if self.sent || (allow && (!self.armed || self.expired())) {
            return;
        }
        match self.core.answer_ai_request(&self.request.id, allow) {
            Ok(()) => self.sent = true,
            Err(error) => self.error = Some(error),
        }
        cx.notify();
        cx.defer(sync);
    }
}

impl Render for RequestView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.ticking {
            self.ticking = true;
            // A request is answered only after it has been on screen for a moment, and the window follows its expiry.
            cx.spawn(async move |view, cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(700))
                    .await;
                loop {
                    if view
                        .update(cx, |this, cx| {
                            this.armed = true;
                            cx.notify();
                        })
                        .is_err()
                    {
                        break;
                    }
                    cx.background_executor()
                        .timer(Duration::from_millis(250))
                        .await;
                }
            })
            .detach();
        }
        let colors = crate::settings::palette(cx);
        let request = &self.request;
        let proposal = request.host_proposal.as_ref();
        let kind = proposal.map(|p| p.kind.as_str());
        let words = words(kind);
        let transfer = matches!(kind, Some("scp_upload" | "scp_download"));
        let sudo = kind == Some("sudo_exec");
        let sql = matches!(kind, Some("query_database" | "execute_database"));
        let muted = |text: String| div().text_sm().text_color(rgb(colors.muted)).child(text);
        let mut panel = div()
            .id("ai-request")
            .size_full()
            .overflow_y_scroll()
            .p_3()
            .bg(rgb(colors.surface))
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_lg().child(words.title))
            .child(muted(words.description.into()));
        if words.subject == Subject::Database {
            panel = panel.child(format!("Database: {}", reveal(&request.alias)));
        } else {
            let id = if words.subject == Subject::NewHost {
                "New record · AI access remains off".to_owned()
            } else {
                format!("ID: {}", request.host_id.as_deref().map(reveal).unwrap_or_else(|| "Legacy alias".into()))
            };
            let user = request.user.as_deref().map(|user| format!("{}@", reveal(user))).unwrap_or_default();
            let port = request.port.as_deref().map(|port| format!(":{}", reveal(port))).unwrap_or_default();
            panel = panel
                .child(format!("Host: {} · {id}", reveal(&request.alias)))
                .child(format!(
                    "Resolved: {user}{}{port}",
                    reveal(request.hostname.as_deref().unwrap_or(&request.alias))
                ));
        }
        if proposal.is_none() || transfer || sudo {
            let route = if request.route.is_empty() {
                "Direct".to_owned()
            } else {
                request.route.iter().map(|hop| reveal(hop)).collect::<Vec<_>>().join(" → ")
            };
            panel = panel.child(format!("Route: {route}"));
        }
        let requester = if request.requested_by.is_empty() {
            "Unknown".to_owned()
        } else {
            request.requested_by.iter().map(|name| reveal(name)).collect::<Vec<_>>().join(" → ")
        };
        let requester_id = request.requester_id.as_deref().map(|id| format!(" · {}", reveal(id))).unwrap_or_default();
        let info = &request.client_info;
        let reported: Vec<_> = [&info.title, &info.name, &info.version]
            .into_iter()
            .flatten()
            .map(|value| reveal(&value.chars().take(100).collect::<String>()))
            .collect();
        panel = panel
            .child(muted(format!("Observed requester: {requester}{requester_id}")))
            .child(muted(format!(
                "Self-reported client: {}",
                if reported.is_empty() { "Unknown".to_owned() } else { reported.join(" · ") }
            )));
        if let Some(proposal) = proposal.filter(|_| !sudo) {
            for (label, value) in &proposal.settings {
                let value = if value.is_empty() { "None".to_owned() } else { reveal(value) };
                panel = panel.child(format!("{}: {value}", reveal(label)));
            }
        }
        if proposal.is_none() || sudo || sql {
            panel = panel
                .child(muted(if sql { "SQL statement" } else { "Remote command" }.into()))
                .child(
                    div()
                        .p_2()
                        .border_1()
                        .border_color(rgb(colors.border))
                        .font_family("monospace")
                        .text_sm()
                        .children(request.command.split('\n').map(|line| div().child(reveal(line)))),
                );
        }
        panel = panel.child(muted(words.note.into()));
        let expired = self.expired();
        if expired && !self.sent {
            panel = panel.child(
                div()
                    .text_color(rgb(colors.error))
                    .child("This request expired. Ask the client to start a fresh request."),
            );
        }
        panel
            .when_some(self.error.clone(), |panel, error| {
                panel.child(div().text_color(rgb(colors.error)).child(error))
            })
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("deny-ai-request")
                            .label("Deny")
                            .disabled(self.sent)
                            .on_click(cx.listener(|this, _, _, cx| this.answer(false, cx))),
                    )
                    .child(
                        Button::new("allow-ai-request")
                            .label(words.button)
                            .disabled(self.sent || !self.armed || expired)
                            .on_click(cx.listener(|this, _, _, cx| this.answer(true, cx))),
                    ),
            )
    }
}

/// The request on screen. The oldest waits first, as the owner lists them.
#[derive(Default)]
struct Shown(Option<(String, AnyWindowHandle)>);
impl Global for Shown {}

/// Shows the oldest request that waits, and closes the window of one that no longer does.
pub(crate) fn sync(cx: &mut App) {
    let Some(core) = crate::settings::owner(cx) else {
        return;
    };
    let waiting = core.ai_requests();
    if !cx.has_global::<Shown>() {
        cx.set_global(Shown::default());
    }
    if let Some((id, handle)) = cx.global_mut::<Shown>().0.take() {
        if waiting.iter().any(|request| request.id == id)
            && handle.update(cx, |_, _, _| ()).is_ok()
        {
            cx.global_mut::<Shown>().0 = Some((id, handle));
            return;
        }
        let _ = handle.update(cx, |_, window, _| window.remove_window());
    }
    let Some(request) = waiting.into_iter().next() else {
        return;
    };
    let id = request.id.clone();
    let closing = (core.clone(), id.clone());
    let bounds = gpui::Bounds::centered(None, gpui::size(gpui::px(600.), gpui::px(520.)), cx);
    let opened = cx.open_window(
        gpui::WindowOptions {
            window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
            window_min_size: Some(gpui::size(gpui::px(420.), gpui::px(320.))),
            titlebar: Some(gpui::TitlebarOptions {
                title: Some("AI request".into()),
                ..Default::default()
            }),
            ..crate::window_options()
        },
        move |window, cx| {
            window.set_window_title("AI request");
            crate::settings::watch_window(window);
            // Closing the window answers no.
            window.on_window_should_close(cx, move |_, cx| {
                let _ = closing.0.answer_ai_request(&closing.1, false);
                cx.defer(sync);
                true
            });
            let view = cx.new(|_| RequestView {
                core,
                request,
                ticking: false,
                armed: false,
                sent: false,
                error: None,
            });
            cx.new(|cx| gpui_component::Root::new(view, window, cx))
        },
    );
    if let Ok(handle) = opened {
        cx.global_mut::<Shown>().0 = Some((id, handle.into()));
        cx.activate(true);
    }
}

/// Render a waiting request and the access page with synthetic data on an isolated library.
pub(crate) fn smoke(window: &mut Window, cx: &mut App) {
    let (core, directory) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    core.create_host(&lunport_service::desktop_core::HostDraft {
        alias: "web-1".into(),
        hostname: "web-1.example.com".into(),
        user: "frank".into(),
        port: 22,
    })
    .unwrap();
    let request = McpPendingRequest {
        id: "smoke-request".into(),
        alias: "web-1".into(),
        command: "uptime\n# a second line".into(),
        hostname: Some("web-1.example.com".into()),
        user: Some("frank".into()),
        port: Some("22".into()),
        requested_by: vec!["agent".into()],
        requested_at_ms: now_ms(),
        ..Default::default()
    };
    let owner = core.clone();
    let view = cx.new(|_| RequestView {
        core: owner,
        request,
        ticking: false,
        armed: false,
        sent: false,
        error: None,
    });
    let shown = view.clone();
    window.replace_root(cx, |window, cx| gpui_component::Root::new(shown, window, cx));
    window.on_next_frame(move |window, cx| {
        view.update(cx, |view, cx| {
            // Allowing is ignored until the request has been on screen; then the owner answers that nothing waits under this id.
            view.answer(true, cx);
            assert!(!view.sent && view.error.is_none());
            view.armed = true;
            view.answer(true, cx);
            assert!(!view.sent && view.error.is_some());
        });
        let page = crate::settings::smoke_ai_access(core.clone(), window, cx);
        window.replace_root(cx, |window, cx| gpui_component::Root::new(page, window, cx));
        window.on_next_frame(move |window, cx| {
            let status = core.ai_status().unwrap();
            assert!(status.enabled && status.max_transfer_mib == 64);
            let rows = core.ai_access_rows().unwrap();
            assert!(rows.hosts.iter().any(|host| host.name == "web-1" && host.allowed));
            println!("Rendered an AI request that only its own window answers, and changed AI access on an isolated library.");
            drop(directory);
            crate::settings::smoke(window, cx);
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kind_of_request_has_its_own_words_and_hidden_text_is_written_out() {
        assert_eq!(words(None).button, "Allow once");
        assert_eq!(words(Some("sudo_exec")).button, "Run with sudo");
        assert!(words(Some("execute_database")).subject == Subject::Database);
        assert!(words(Some("start_tunnel")).subject == Subject::Host);
        assert!(words(Some("a_newer_kind")).subject == Subject::NewHost);
        assert_eq!(reveal("web-1"), "web-1");
        assert_eq!(reveal("a\u{202E}b\nc"), "a⟨U+202E⟩b⟨U+000A⟩c");
    }
}
