//! Read the profile's activity history and access saved for the current library.
use super::Settings;
use gpui::{Context, ElementId, Window, div, prelude::*};
use gpui_component::{Disableable, button::Button};
use lunport_service::mcp::{ApprovalMode, LocalAccess, McpAuditEntry};
use std::time::{SystemTime, UNIX_EPOCH};

const PAGE: usize = 20;

pub(super) struct Activity {
    busy: bool,
    access: Option<LocalAccess>,
    entries: Vec<McpAuditEntry>,
    errors: Vec<String>,
    page: usize,
    expanded: Option<usize>,
}

impl Activity {
    pub(super) fn new(cx: &mut Context<Self>) -> Self {
        let mut panel = Self {
            busy: false,
            access: None,
            entries: vec![],
            errors: vec![],
            page: 0,
            expanded: None,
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
        let read = cx
            .background_executor()
            .spawn(async move { (core.saved_ai_access(), core.saved_ai_activity(None)) });
        cx.spawn(async move |view, cx| {
            let (access, log) = read.await;
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                this.errors.clear();
                this.access = access.map_err(|e| this.errors.push(e)).ok();
                this.entries = match log {
                    Ok(log) => {
                        this.errors.extend(log.audit_error);
                        log.entries.unwrap_or_default()
                    }
                    Err(e) => {
                        this.errors.push(e);
                        vec![]
                    }
                };
                this.page = 0;
                this.expanded = None;
                cx.notify();
            });
        })
        .detach();
        cx.notify();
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
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .child("Saved AI access")
            .child("The GPUI desktop can read these settings. Its AI bridge is offline.")
            .child(
                Button::new("refresh-activity")
                    .label("Refresh")
                    .disabled(self.busy)
                    .on_click(cx.listener(|this, _, _, cx| this.reload(cx))),
            );
        if let Some(access) = &self.access {
            let mode = match access.mode {
                ApprovalMode::Ask => "Ask for approval",
                ApprovalMode::AutoLog => "Auto-log",
            };
            let enabled = if access.enabled { "On" } else { "Off" };
            panel = panel.child(format!(
                "{enabled} · {mode} · Transfer limit {} MiB",
                access.limit_mib
            ));
            for (title, names) in [
                ("Individual hosts", &access.hosts),
                ("Groups", &access.groups),
                ("Databases", &access.databases),
            ] {
                let names = if names.is_empty() {
                    "None".to_owned()
                } else {
                    names
                        .iter()
                        .map(|name| name.escape_debug().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                panel = panel.child(format!("{title} · {names}"));
            }
        }
        panel = panel.child("AI activity in this profile");
        for error in &self.errors {
            panel = panel.child(error.escape_debug().to_string());
        }
        if self.busy {
            panel = panel.child("Loading…");
        }
        if self.entries.is_empty() && !self.busy && self.errors.is_empty() {
            panel = panel.child("No recorded AI activity.");
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        for (index, entry) in self
            .entries
            .iter()
            .enumerate()
            .skip(self.page * PAGE)
            .take(PAGE)
        {
            let label = entry
                .database
                .as_deref()
                .or(entry.tunnel.as_deref())
                .unwrap_or(&entry.alias);
            let label = if label.is_empty() { "Request" } else { label };
            let stamp = if entry.at_ms == 0 {
                entry.completed_at_ms
            } else {
                entry.at_ms
            };
            let expanded = self.expanded == Some(index);
            panel = panel.child(
                Button::new(ElementId::NamedInteger("audit-entry".into(), index as u64))
                    .label(format!(
                        "{} · {} · {}",
                        elapsed(stamp, now),
                        label.escape_debug(),
                        entry.outcome.escape_debug()
                    ))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.expanded = if expanded { None } else { Some(index) };
                        cx.notify();
                    })),
            );
            if expanded {
                panel = panel.child(entry.command.escape_debug().to_string());
                if let Some(client) = entry
                    .client_info
                    .title
                    .as_ref()
                    .or(entry.client_info.name.as_ref())
                {
                    panel = panel.child(format!("Client · {}", client.escape_debug()));
                }
                if let Some(reason) = entry.stop.as_ref().and_then(|s| s.reason.as_ref()) {
                    panel = panel.child(reason.escape_debug().to_string());
                }
                if let Some(code) = entry.exit_code {
                    panel = panel.child(format!("Exit code {code}"));
                }
            }
        }
        let pages = self.entries.len().div_ceil(PAGE);
        if pages > 1 {
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("newer-activity")
                            .label("Newer")
                            .disabled(self.page == 0)
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.page = v.page.saturating_sub(1);
                                v.expanded = None;
                                cx.notify();
                            })),
                    )
                    .child(format!("{} / {pages}", self.page + 1))
                    .child(
                        Button::new("older-activity")
                            .label("Older")
                            .disabled(self.page + 1 >= pages)
                            .on_click(cx.listener(move |v, _, _, cx| {
                                v.page = (v.page + 1).min(pages - 1);
                                v.expanded = None;
                                cx.notify();
                            })),
                    ),
            );
        }
        panel
    }
}
