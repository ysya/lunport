//! The page's states for the preview, with a synthetic account in memory: the preview's library has none.
use super::{devices::DeviceRow, *};

/// What the preview shows in place of what the account would answer. While it is set, the page reads no status of its own.
#[derive(Default)]
pub(super) struct Preview {
    pub(super) accounts: Option<Vec<DeviceRow>>,
    pub(super) members: Option<Vec<DeviceRow>>,
    /// Where the page is scrolled to, so a state further down than the window shows can be looked at.
    pub(super) scroll: gpui::ScrollHandle,
}

/// A configured library whose encrypted sync is ready on this device.
fn ready() -> Status {
    Status {
        observation: "1".into(),
        available: true,
        configured: true,
        phase: "active".into(),
        automatic_phase: "ready",
        service: Some("https://sync.example.com".into()),
        account_id: Some("a".repeat(64)),
        device_id: Some("b".repeat(32)),
        has_session: true,
        account_authenticated: true,
        needs_recovery: false,
        reconnect_available: false,
        replacement_pending: false,
        needs_reconciliation: false,
        can_sync: true,
        login_pending: false,
        root_fingerprint: Some("c".repeat(64)),
        membership_head: Some("d".repeat(64)),
        authorization_epoch: Some("1".into()),
        pending: 0,
        conflicts: 0,
        notices: vec![],
        error: None,
        cooldown_seconds: 0,
        cooldown_until_ms: None,
        syncing: false,
        connecting: false,
        automatic_sync: true,
    }
}

impl SyncDocument {
    /// The page in the state the preview names after `sync`: `-ready`, `-failure`, `-offline`, `-signed-out`, `-sign-in` (the
    /// sign-in has ended), `-conflicts`, `-notices` (what syncing settled by itself), `-devices` (scrolled to its lists), `-cooldown`
    /// (counting down), `-setup`, `-unlock`, `-revoked`, `-reconnecting`, `-signing-in` (a new account waiting for the browser),
    /// `-settings` (the settings open before their lists arrive), `-stale` (the last read failed over a status already shown) or
    /// `-unreadable` (a new server whose sign-in methods could not be read) or `-unavailable` (the first status read failed).
    /// `sync` alone is the preview library's own state: sync not set up.
    pub(in super::super) fn preview(&mut self, state: &str, window: &mut Window, cx: &mut Context<Self>) {
        let mut status = ready();
        let mut preview = Preview::default();
        // A library with no account yet, whose server address has been typed.
        let service = self.service.clone();
        let new_account = |status: &mut Status, window: &mut Window, cx: &mut Context<Self>| {
            status.configured = false;
            status.phase = "signed_out".into();
            status.automatic_phase = "signed_out";
            status.service = None;
            status.account_id = None;
            status.device_id = None;
            status.has_session = false;
            status.account_authenticated = false;
            status.root_fingerprint = None;
            status.membership_head = None;
            status.authorization_epoch = None;
            status.can_sync = false;
            status.automatic_sync = false;
            service.update(cx, |field, cx| field.set_value("https://sync.example.com", window, cx));
        };
        let state = state.trim_start_matches("sync").trim_start_matches('-');
        match state {
            "ready" => {}
            "failure" => status.error = Some("Invalid central sync protocol data.".into()),
            "cooldown" => status.cooldown_seconds = 25,
            "offline" | "signed-out" | "sign-in" => {
                status.has_session = false;
                status.account_authenticated = false;
                status.pending = 2;
                if state == "offline" {
                    status.automatic_phase = "offline";
                    status.error = Some("Could not contact the account service. Local changes are retained.".into());
                } else {
                    status.automatic_phase = if state == "sign-in" { "sign_in_required" } else { "signed_out" };
                    if state == "signed-out" {
                        status.phase = "signed_out".into();
                    }
                    status.can_sync = false;
                }
            }
            "stale" | "unavailable" => self.refresh_failed = true,
            "settings" => self.settings_open = true,
            "signing-in" => {
                new_account(&mut status, window, cx);
                status.login_pending = true;
            }
            "unreadable" => {
                new_account(&mut status, window, cx);
                self.discovery_task = None;
                self.discovery = Some(("https://sync.example.com".into(), true));
            }
            "unlock" => {
                status.phase = "awaiting_approval".into();
                status.automatic_phase = "password_unlock";
                status.root_fingerprint = None;
                status.membership_head = None;
                status.can_sync = false;
            }
            "setup" => {
                status.phase = "setup".into();
                status.automatic_phase = "password_setup";
                status.root_fingerprint = None;
                status.membership_head = None;
                status.can_sync = false;
            }
            "revoked" | "reconnecting" => {
                let revoked = state.ends_with("revoked");
                status.phase = if revoked { "revoked" } else { "active" }.into();
                status.automatic_phase = if revoked { "password_recovery" } else { "connecting" };
                status.needs_recovery = true;
                status.connecting = !revoked;
                status.can_sync = !revoked;
            }
            "conflicts" => {
                status.conflicts = 1;
                self.reviews.conflicts = vec![lunport_service::desktop_core::sync_ui::Conflict {
                    id: "1".repeat(64),
                    token: "2".repeat(64),
                    kind: "host".into(),
                    name: "web-1".into(),
                    database: false,
                    local: Some(serde_json::json!({ "hostname": "web-1.example.com", "port": 22, "user": "frank" })),
                    remote: Some(serde_json::json!({ "hostname": "web-2.example.com", "port": 2222, "user": "frank" })),
                    local_deleted: false,
                    remote_deleted: false,
                    remote_revision: "3".into(),
                    can_resolve: true,
                    can_remote: true,
                    can_copy: true,
                    catalog: None,
                }];
            }
            "notices" => {
                let notice = |id: &str, text: &str| lunport_service::desktop_core::sync_ui::SyncNotice { id: id.repeat(32), text: text.into() };
                status.notices = vec![
                    notice("1", "Host “web-1” was deleted on another device, but you had changed it on this one, so it was kept."),
                    notice("2", "Two devices each have a Host named “web-2”. The one saved later, on this device, is now “web-2-2”."),
                ];
            }
            "devices" => {
                self.settings_open = true;
                self.membership_open = true;
                use super::devices::Revoke;
                use lunport_service::desktop_core::sync_ui::{AccountSelection, MembershipSelection};
                let device = |name: &str, current: bool, state, code: String, revoke| DeviceRow {
                    name: name.into(),
                    current,
                    state,
                    code,
                    revoke,
                };
                let other = "e".repeat(32);
                preview.accounts = Some(vec![
                    device("frank@laptop", true, "Active", format!("Device ID: {}", "b".repeat(32)), Some(("Revoke device…", Revoke::Account(AccountSelection {
                        device: "b".repeat(32),
                        authorization_epoch: "1".into(),
                        created_at_ms: "1".into(),
                    })))),
                    device("web-1", false, "Active", format!("Device ID: {other}"), Some(("Revoke device…", Revoke::Account(AccountSelection {
                        device: other.clone(),
                        authorization_epoch: "1".into(),
                        created_at_ms: "2".into(),
                    })))),
                ]);
                preview.members = Some(vec![
                    device("frank@laptop", true, "Approved", "SHA256:ExampleOnly".into(), None),
                    device("web-1", false, "Approved", "SHA256:ExampleSecond".into(), Some(("Revoke device…", Revoke::Member(MembershipSelection {
                        device: other,
                        fingerprint: "SHA256:ExampleSecond".into(),
                        membership_head: "d".repeat(64),
                        authorization_epoch: "1".into(),
                    })))),
                ]);
                // The lists are under the settings, past the window's height.
                preview.scroll.scroll_to_bottom();
            }
            _ => return,
        }
        self.reviews.conflicts_asked = true;
        self.reviews.progress_asked = true;
        self.status = (state != "unavailable").then_some(status);
        self.loading = false;
        self.preview = Some(preview);
        self.poll = None;
        self.start_cooldown(cx);
        cx.notify();
    }
}
