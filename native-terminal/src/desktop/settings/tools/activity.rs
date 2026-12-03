//! The profile's recorded AI requests, read again while the page is open and narrowed by what became of each.
use super::Settings;
use gpui::{Context, ElementId, Entity, Subscription, Window, div, prelude::*};
use gpui_component::{
    Disableable,
    button::Button,
    input::{Input, InputEvent, InputState},
};
use lunport_service::mcp::{McpAuditEntry, McpStopKind};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PAGE: usize = 20;
/// How often an open page asks whether the log moved on.
const REFRESH: Duration = Duration::from_secs(2);

/// What became of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Succeeded,
    Failed,
    NotRun,
    Error,
    Unknown,
}

/// The kind of action a request asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Command,
    Transfer,
    Tunnel,
    Database,
    Change,
    ServerKey,
}

const KINDS: [(Option<Kind>, &str); 5] = [
    (None, "All"),
    (Some(Kind::Succeeded), "Succeeded"),
    (Some(Kind::Failed), "Failed"),
    (Some(Kind::NotRun), "Not run"),
    (Some(Kind::Error), "Error"),
];
const ACTIONS: [(Option<Action>, &str); 7] = [
    (None, "All actions"),
    (Some(Action::Command), "Commands"),
    (Some(Action::Transfer), "File transfers"),
    (Some(Action::Tunnel), "Tunnels"),
    (Some(Action::Database), "Databases"),
    (Some(Action::Change), "Host and route changes"),
    (Some(Action::ServerKey), "Server keys"),
];

/// The outcomes that record a completed change, and what the page calls each.
fn done(outcome: &str) -> Option<&'static str> {
    Some(match outcome {
        "scp_uploaded" => "Uploaded",
        "scp_downloaded" => "Downloaded",
        "host_created" => "Host created",
        "host_updated" => "Host updated",
        "host_key_verified" => "Fingerprint verified",
        "transport_set" => "Route saved",
        "transport_removed" => "Route removed",
        "tunnel_created" => "Tunnel created",
        "tunnel_updated" => "Tunnel updated",
        "tunnel_deleted" => "Tunnel deleted",
        "tunnel_started" => "Tunnel started",
        "tunnel_stopped" => "Tunnel stopped",
        "database_created" => "Database created",
        "database_updated" => "Database updated",
        "database_deleted" => "Database deleted",
        "database_started" => "Database started",
        "database_stopped" => "Database stopped",
        "database_queried" => "Query completed",
        "database_executed" => "Write completed",
        _ => return None,
    })
}

/// Whether the entry is of a command that ran: its end is what it records.
fn ran_command(entry: &McpAuditEntry) -> bool {
    entry.outcome == "allowed" || (entry.outcome == "canceled" && entry.ended.is_some())
}

/// What became of the request: what stopped it, else what it recorded. Nothing is inferred from a missing exit status.
pub(super) fn result(entry: &McpAuditEntry) -> (Kind, String) {
    let fixed = |kind, label: &str| (kind, label.to_owned());
    if entry.outcome == "database_write_uncertain" {
        return fixed(Kind::Unknown, "Write outcome uncertain");
    }
    if let Some(stop) = &entry.stop {
        return match stop.kind {
            McpStopKind::Refused => fixed(Kind::NotRun, "Refused by you"),
            McpStopKind::NoAnswer => fixed(Kind::NotRun, "No answer"),
            McpStopKind::Canceled => fixed(Kind::NotRun, "Canceled"),
            McpStopKind::NotAllowed => fixed(Kind::NotRun, "Not allowed"),
            McpStopKind::Error => fixed(Kind::Error, "Error"),
        };
    }
    if matches!(entry.outcome.as_str(), "tunnel_starting" | "database_starting") {
        return fixed(Kind::Unknown, "Still connecting");
    }
    if let Some(label) = done(&entry.outcome) {
        return fixed(Kind::Succeeded, label);
    }
    if entry.outcome.contains("_not_") {
        return fixed(Kind::NotRun, "Not completed");
    }
    if ran_command(entry) {
        return match (entry.ended.as_deref(), entry.exit_code) {
            (Some("canceled"), _) => fixed(Kind::Failed, "Canceled while running"),
            (Some("timed_out"), _) => fixed(Kind::Failed, "Timed out"),
            (Some("truncated"), _) => fixed(Kind::Failed, "Output limit reached"),
            (Some("disconnected"), _) => fixed(Kind::Failed, "Connection lost"),
            (Some("signaled"), _) => fixed(Kind::Failed, "Stopped by signal"),
            _ if entry.signal.is_some() => fixed(Kind::Failed, "Stopped by signal"),
            (_, Some(code)) if code != 0 => (Kind::Failed, format!("Failed · exit {code}")),
            (Some("exited"), Some(0)) => fixed(Kind::Succeeded, "Succeeded"),
            _ => fixed(Kind::Unknown, "Result unavailable"),
        };
    }
    match entry.outcome.as_str() {
        "canceled" => fixed(Kind::NotRun, "Canceled"),
        "denied" => fixed(Kind::NotRun, "Denied"),
        "timed_out" => fixed(Kind::NotRun, "Timed out"),
        "error" => fixed(Kind::Error, "Error"),
        "failed" => fixed(Kind::Failed, "Failed"),
        _ => fixed(Kind::Unknown, "Result unavailable"),
    }
}

pub(super) fn action(entry: &McpAuditEntry) -> Action {
    let outcome = entry.outcome.as_str();
    if outcome.starts_with("scp_") {
        Action::Transfer
    } else if outcome.starts_with("tunnel_") {
        Action::Tunnel
    } else if outcome.starts_with("database_") {
        Action::Database
    } else if outcome.starts_with("host_key_") {
        Action::ServerKey
    } else if outcome.starts_with("transport_")
        || matches!(
            outcome,
            "host_created" | "host_creation_not_completed" | "host_updated" | "host_update_not_completed"
        )
    {
        Action::Change
    } else {
        Action::Command
    }
}

/// What a row is named after: the database, the tunnel, or the host.
fn subject(entry: &McpAuditEntry) -> &str {
    let name = entry
        .database
        .as_deref()
        .or(entry.tunnel.as_deref())
        .unwrap_or(&entry.alias);
    if name.is_empty() { "Request" } else { name }
}

fn matches(entry: &McpAuditEntry, search: &str, kind: Option<Kind>, wanted: Option<Action>) -> bool {
    if kind.is_some_and(|kind| result(entry).0 != kind) || wanted.is_some_and(|wanted| action(entry) != wanted) {
        return false;
    }
    let search = search.trim().to_lowercase();
    search.is_empty()
        || [subject(entry), &entry.command, &entry.alias]
            .into_iter()
            .chain(entry.requested_by.iter().map(String::as_str))
            .any(|text| text.to_lowercase().contains(&search))
}

pub(super) struct Activity {
    busy: bool,
    polling: bool,
    revision: Option<u64>,
    entries: Vec<McpAuditEntry>,
    errors: Vec<String>,
    page: usize,
    expanded: Option<String>,
    kind: Option<Kind>,
    action: Option<Action>,
    search: Entity<InputState>,
    _search: Subscription,
}

impl Activity {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search host, command or client"));
        let changed = cx.subscribe(&search, |this, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                this.page = 0;
                cx.notify();
            }
        });
        let mut panel = Self {
            busy: false,
            polling: false,
            revision: None,
            entries: vec![],
            errors: vec![],
            page: 0,
            expanded: None,
            kind: None,
            action: None,
            search,
            _search: changed,
        };
        panel.reload(cx);
        panel
    }

    fn reload(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(core) = cx.global::<Settings>().owner.clone() else {
            return;
        };
        self.busy = true;
        let since = self.revision;
        let read = cx
            .background_executor()
            .spawn(async move { core.saved_ai_activity(since) });
        cx.spawn(async move |view, cx| {
            let log = read.await;
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                this.errors.clear();
                match log {
                    Ok(log) => {
                        this.errors.extend(log.audit_error);
                        this.revision = Some(log.revision);
                        // An unchanged log keeps the page, the filters and the opened entry where they are.
                        if let Some(entries) = log.entries {
                            this.entries = entries;
                        }
                    }
                    Err(error) => this.errors.push(error),
                }
                cx.notify();
            });
        })
        .detach();
    }
}

fn elapsed(at: u64, now: u64) -> String {
    if at == 0 {
        return "Unknown time".into();
    }
    let seconds = now.saturating_sub(at) / 1000;
    match seconds {
        0..60 => "Just now".into(),
        60..3600 => format!("{} min ago", seconds / 60),
        3600..86400 => format!("{} h ago", seconds / 3600),
        _ => format!("{} d ago", seconds / 86400),
    }
}

impl Render for Activity {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.polling {
            self.polling = true;
            cx.spawn(async move |view, cx| {
                loop {
                    cx.background_executor().timer(REFRESH).await;
                    if view.update(cx, |this, cx| this.reload(cx)).is_err() {
                        break;
                    }
                }
            })
            .detach();
        }
        let search = self.search.read(cx).value().to_string();
        let mut filters = div().flex().flex_wrap().gap_1();
        for (index, (kind, label)) in KINDS.into_iter().enumerate() {
            let chosen = self.kind == kind;
            filters = filters.child(
                Button::new(ElementId::NamedInteger("activity-kind".into(), index as u64))
                    .label(if chosen { format!("● {label}") } else { label.to_owned() })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.kind = kind;
                        this.page = 0;
                        cx.notify();
                    })),
            );
        }
        let position = ACTIONS.iter().position(|(action, _)| *action == self.action).unwrap_or(0);
        filters = filters.child(
            Button::new("activity-action")
                .label(format!("Show: {}", ACTIONS[position].1))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.action = ACTIONS[(position + 1) % ACTIONS.len()].0;
                    this.page = 0;
                    cx.notify();
                })),
        );
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .child("AI activity in this profile")
            .child(Input::new(&self.search))
            .child(filters);
        for error in &self.errors {
            panel = panel.child(error.escape_debug().to_string());
        }
        let visible: Vec<&McpAuditEntry> = self
            .entries
            .iter()
            .filter(|entry| matches(entry, &search, self.kind, self.action))
            .collect();
        if self.entries.is_empty() && self.revision.is_none() && self.busy {
            panel = panel.child("Loading…");
        } else if self.entries.is_empty() && self.errors.is_empty() {
            panel = panel.child("No recorded AI activity.");
        } else if visible.is_empty() {
            panel = panel.child("No recorded request matches these filters.");
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let pages = visible.len().div_ceil(PAGE);
        let page = self.page.min(pages.saturating_sub(1));
        for (index, entry) in visible.iter().enumerate().skip(page * PAGE).take(PAGE) {
            let stamp = if entry.at_ms == 0 {
                entry.completed_at_ms
            } else {
                entry.at_ms
            };
            let expanded = self.expanded.as_deref() == Some(entry.id.as_str());
            let id = entry.id.clone();
            panel = panel.child(
                Button::new(ElementId::NamedInteger("audit-entry".into(), index as u64))
                    .label(format!(
                        "{} · {} · {}",
                        elapsed(stamp, now),
                        subject(entry).escape_debug(),
                        result(entry).1
                    ))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.expanded = if expanded { None } else { Some(id.clone()) };
                        cx.notify();
                    })),
            );
            if expanded {
                panel = panel.child(entry.command.escape_debug().to_string());
                if !entry.requested_by.is_empty() {
                    panel = panel.child(format!(
                        "Observed requester · {}",
                        entry
                            .requested_by
                            .iter()
                            .map(|name| name.escape_debug().to_string())
                            .collect::<Vec<_>>()
                            .join(" → ")
                    ));
                }
                if let Some(client) = entry
                    .client_info
                    .title
                    .as_ref()
                    .or(entry.client_info.name.as_ref())
                {
                    panel = panel.child(format!("Self-reported client · {}", client.escape_debug()));
                }
                if let Some(reason) = entry.stop.as_ref().and_then(|s| s.reason.as_ref()) {
                    panel = panel.child(reason.escape_debug().to_string());
                }
                if let Some(code) = entry.exit_code {
                    panel = panel.child(format!("Exit code {code}"));
                }
            }
        }
        if pages > 1 {
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("newer-activity")
                            .label("Newer")
                            .disabled(page == 0)
                            .on_click(cx.listener(move |v, _, _, cx| {
                                v.page = page.saturating_sub(1);
                                cx.notify();
                            })),
                    )
                    .child(format!("{} / {pages}", page + 1))
                    .child(
                        Button::new("older-activity")
                            .label("Older")
                            .disabled(page + 1 >= pages)
                            .on_click(cx.listener(move |v, _, _, cx| {
                                v.page = (page + 1).min(pages - 1);
                                cx.notify();
                            })),
                    ),
            );
        }
        panel
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lunport_service::mcp::McpStop;

    fn entry(outcome: &str) -> McpAuditEntry {
        McpAuditEntry {
            id: outcome.into(),
            alias: "web-1".into(),
            command: "uptime".into(),
            outcome: outcome.into(),
            ..Default::default()
        }
    }

    #[test]
    fn a_request_is_named_by_what_stopped_it_or_what_it_recorded() {
        let mut ran = entry("allowed");
        assert_eq!(result(&ran), (Kind::Unknown, "Result unavailable".into()));
        ran.ended = Some("exited".into());
        ran.exit_code = Some(0);
        assert_eq!(result(&ran), (Kind::Succeeded, "Succeeded".into()));
        ran.exit_code = Some(3);
        assert_eq!(result(&ran), (Kind::Failed, "Failed · exit 3".into()));
        ran.stop = Some(McpStop {
            kind: McpStopKind::Refused,
            window: None,
            reason: None,
        });
        assert_eq!(result(&ran), (Kind::NotRun, "Refused by you".into()));
        assert_eq!(result(&entry("tunnel_started")).0, Kind::Succeeded);
        assert_eq!(result(&entry("database_not_started")).0, Kind::NotRun);
        assert_eq!(result(&entry("tunnel_starting")).1, "Still connecting");
        assert_eq!(result(&entry("database_write_uncertain")).0, Kind::Unknown);
        assert_eq!(result(&entry("denied")).1, "Denied");
    }

    #[test]
    fn filters_narrow_by_result_action_and_text() {
        assert_eq!(action(&entry("scp_uploaded")), Action::Transfer);
        assert_eq!(action(&entry("host_key_verified")), Action::ServerKey);
        assert_eq!(action(&entry("transport_set")), Action::Change);
        assert_eq!(action(&entry("host_updated")), Action::Change);
        assert_eq!(action(&entry("database_queried")), Action::Database);
        assert_eq!(action(&entry("allowed")), Action::Command);
        let saved = entry("tunnel_started");
        assert!(matches(&saved, "", None, None));
        assert!(matches(&saved, " WEB ", Some(Kind::Succeeded), Some(Action::Tunnel)));
        assert!(!matches(&saved, "", Some(Kind::Failed), None));
        assert!(!matches(&saved, "", None, Some(Action::Command)));
        assert!(!matches(&saved, "database", None, None));
    }
}
