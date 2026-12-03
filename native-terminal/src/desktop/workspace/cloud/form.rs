use super::super::choices::{Choices, choices};
use super::*;
use gpui_component::select::Select;

pub(super) fn input(
    value: impl Into<SharedString>,
    w: &mut Window,
    cx: &mut App,
) -> Entity<InputState> {
    cx.new(|cx| InputState::new(w, cx).default_value(value))
}
pub(super) fn text(input: &Entity<InputState>, cx: &App) -> String {
    input.read(cx).value().trim().to_owned()
}
pub(super) fn optional(input: &Entity<InputState>, cx: &App) -> Option<String> {
    let s = text(input, cx);
    (!s.is_empty()).then_some(s)
}
pub(super) fn field(label: &'static str, value: &Entity<InputState>, disabled: bool) -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(label)
        .child(Input::new(value).disabled(disabled))
}
pub(super) struct RouteForm {
    pub original: Option<CloudHost>,
    alias: Entity<InputState>,
    pub username: Entity<InputState>,
    port: Entity<InputState>,
    pub project: Entity<InputState>,
    zone: Entity<InputState>,
    instance: Entity<InputState>,
    interface: Entity<InputState>,
    pub account: Entity<InputState>,
    os: Choices<bool>,
    entitlements: Entity<InputState>,
    pub location: Entity<InputState>,
    duration: Entity<InputState>,
}
impl RouteForm {
    pub fn new(original: Option<CloudHost>, w: &mut Window, cx: &mut App) -> Self {
        let draft = original
            .as_ref()
            .map(|v| v.host.draft.clone())
            .unwrap_or(HostDraft {
                alias: String::new(),
                hostname: String::new(),
                user: String::new(),
                port: 22,
            });
        let kind = original
            .as_ref()
            .and_then(|v| v.route.as_ref())
            .map(|r| r.kind.clone())
            .unwrap_or(TransportKind::GcpIap {
                project: String::new(),
                zone: String::new(),
                instance: String::new(),
                interface: "nic0".into(),
                account: None,
                os_login: false,
                pam: None,
            });
        let TransportKind::GcpIap {
            project,
            zone,
            instance,
            interface,
            account,
            os_login,
            pam,
        } = kind;
        Self {
            original,
            os: choices(
                [("Enabled", true), ("Disabled", false)],
                Some(&os_login),
                w,
                cx,
            ),
            alias: input(draft.alias, w, cx),
            username: input(draft.user, w, cx),
            port: input(draft.port.to_string(), w, cx),
            project: input(project, w, cx),
            zone: input(zone, w, cx),
            instance: input(instance, w, cx),
            interface: input(interface, w, cx),
            account: input(account.unwrap_or_default(), w, cx),
            entitlements: input(
                pam.as_ref()
                    .map(|p| p.entitlements.join(", "))
                    .unwrap_or_default(),
                w,
                cx,
            ),
            location: input(
                pam.as_ref()
                    .map(|p| p.location.clone())
                    .unwrap_or_else(|| "global".into()),
                w,
                cx,
            ),
            duration: input(
                (pam.map_or(1800, |p| p.duration_secs) / 60).to_string(),
                w,
                cx,
            ),
        }
    }
    pub fn read(&self, cx: &App) -> Result<(HostDraft, TransportKind), String> {
        let entitlements: Vec<String> = text(&self.entitlements, cx)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let old = self
            .original
            .as_ref()
            .and_then(|v| v.route.as_ref())
            .and_then(|r| {
                let TransportKind::GcpIap { pam, .. } = &r.kind;
                pam.as_ref()
            });
        let pam = if entitlements.is_empty() {
            None
        } else {
            Some(PamCheck {
                entitlements,
                location: text(&self.location, cx),
                duration_secs: minutes(&self.duration, cx)?,
                justification: old.and_then(|p| p.justification.clone()),
            })
        };
        let host = HostDraft {
            alias: text(&self.alias, cx),
            hostname: self
                .original
                .as_ref()
                .map(|v| v.host.draft.hostname.clone())
                .unwrap_or_default(),
            user: text(&self.username, cx),
            port: text(&self.port, cx)
                .parse()
                .map_err(|_| "Enter an SSH port from 1 to 65535.")?,
        };
        Ok((
            host,
            TransportKind::GcpIap {
                project: text(&self.project, cx),
                zone: text(&self.zone, cx),
                instance: text(&self.instance, cx),
                interface: text(&self.interface, cx),
                account: optional(&self.account, cx),
                os_login: self.os.read(cx).selected_value() == Some(&true),
                pam,
            },
        ))
    }
    pub fn render(&self, busy: bool) -> gpui::Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(field("Host alias", &self.alias, busy))
            .child(field(
                "SSH username",
                &self.username,
                busy || self.original.as_ref().is_some_and(|h| h.host.inherits_user),
            ))
            .child(field(
                "SSH port",
                &self.port,
                busy || self.original.as_ref().is_some_and(|h| h.host.inherits_port),
            ))
            .child(field("Project ID", &self.project, busy))
            .child(field("Zone", &self.zone, busy))
            .child(field("Instance", &self.instance, busy))
            .child(field("Network interface", &self.interface, busy))
            .child(field(
                "Google account (empty for active account)",
                &self.account,
                busy,
            ))
            .child("OS Login")
            .child(Select::new(&self.os).disabled(busy))
            .child(field(
                "PAM entitlement IDs (comma-separated, empty for no grant)",
                &self.entitlements,
                busy,
            ))
            .child(field("PAM location", &self.location, busy))
            .child(field(
                "Default grant duration in minutes",
                &self.duration,
                busy,
            ))
    }
}
pub(super) fn minutes(input: &Entity<InputState>, cx: &App) -> Result<u32, String> {
    text(input, cx)
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=480).contains(n))
        .map(|n| n * 60)
        .ok_or_else(|| "Enter a whole number from 1 to 480 minutes.".into())
}

pub(super) enum Form {
    Route(RouteForm),
    Scope {
        parent: Entity<InputState>,
        location: Entity<InputState>,
        account: Entity<InputState>,
    },
    Grant {
        row: PamEntitlementView,
        reason: Entity<InputState>,
        duration: Entity<InputState>,
    },
}
impl Form {
    pub fn scope(w: &mut Window, cx: &mut App) -> Self {
        Self::Scope {
            parent: input("", w, cx),
            location: input("global", w, cx),
            account: input("", w, cx),
        }
    }
    pub fn grant(row: PamEntitlementView, w: &mut Window, cx: &mut App) -> Self {
        let reason = input(
            row.memory
                .as_ref()
                .map(|m| m.justification.clone())
                .unwrap_or_default(),
            w,
            cx,
        );
        let seconds = row
            .memory
            .as_ref()
            .map_or(row.default_duration_secs, |m| m.duration_secs)
            .min(row.max_duration_secs.unwrap_or(u32::MAX));
        Self::Grant {
            row,
            reason,
            duration: input((seconds / 60).to_string(), w, cx),
        }
    }
}
