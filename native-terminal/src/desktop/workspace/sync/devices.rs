//! The devices with cloud access to the account, and the devices that hold the library's encryption.
use crate::i18n::{message, tr};
use super::*;
use lunport_service::desktop_core::sync_ui::{AccountSelection, MembershipSelection};

/// A device as its list shows it, and how it is revoked when it can be.
#[derive(Clone)]
pub(super) struct DeviceRow {
    pub(super) name: String,
    pub(super) current: bool,
    pub(super) state: &'static str,
    /// The device's id, or its fingerprint in the encryption membership.
    pub(super) code: String,
    pub(super) revoke: Option<(&'static str, Revoke)>,
}

#[derive(Clone)]
pub(super) enum Revoke {
    Account(AccountSelection),
    Member(MembershipSelection),
}

impl SyncDocument {
    /// The account's devices as the list shows them.
    fn account_rows(&self) -> Option<Vec<DeviceRow>> {
        #[cfg(debug_assertions)]
        if let Some(rows) = self.preview.as_ref().and_then(|preview| preview.accounts.clone()) {
            return Some(rows);
        }
        let registry = self.accounts.as_ref()?;
        Some(
            registry
                .devices
                .iter()
                .map(|d| DeviceRow {
                    name: d.name.escape_debug().to_string(),
                    current: d.current,
                    state: match d.state.as_str() {
                        "revoked" if registry.barrier_pending => tr("Revocation pending"),
                        "revoked" => tr("Revoked"),
                        "active" => tr("Active"),
                        _ => tr("Not yet unlocked"),
                    },
                    code: message("Device ID: {0}", &[&d.id]),
                    revoke: (d.state != "revoked" || registry.barrier_pending).then(|| {
                        (
                            if d.state == "revoked" { tr("Finish revocation…") } else { tr("Revoke device…") },
                            Revoke::Account(AccountSelection {
                                device: d.id.clone(),
                                authorization_epoch: registry.authorization_epoch.clone(),
                                created_at_ms: d.created_at_ms.clone(),
                            }),
                        )
                    }),
                })
                .collect(),
        )
    }

    /// The encryption membership's devices as the list shows them.
    fn member_rows(&self) -> Option<Vec<DeviceRow>> {
        #[cfg(debug_assertions)]
        if let Some(rows) = self.preview.as_ref().and_then(|preview| preview.members.clone()) {
            return Some(rows);
        }
        let registry = self.membership.as_ref()?;
        Some(
            registry
                .devices
                .iter()
                .map(|d| DeviceRow {
                    name: d.name.escape_debug().to_string(),
                    current: d.current,
                    state: match d.state.as_str() {
                        "approved" => tr("Approved"),
                        "pending" => tr("Waiting for password unlock"),
                        "revoked" => tr("Revoked"),
                        _ => tr("Revocation requested"),
                    },
                    code: d.fingerprint.clone(),
                    revoke: (!d.current && matches!(d.state.as_str(), "approved" | "access_blocked")).then(|| {
                        (
                            if d.state == "access_blocked" { tr("Finish revocation…") } else { tr("Revoke device…") },
                            Revoke::Member(MembershipSelection {
                                device: d.id.clone(),
                                fingerprint: d.fingerprint.clone(),
                                membership_head: registry.membership_head.clone(),
                                authorization_epoch: registry.authorization_epoch.clone(),
                            }),
                        )
                    }),
                })
                .collect(),
        )
    }

    fn device_list(&self, id: &'static str, rows: Vec<DeviceRow>, s: &Status, disabled: bool, cx: &mut Context<Self>) -> gpui::Div {
        div().w_full().flex().flex_col().gap(rems(0.5)).children(rows.into_iter().enumerate().map(|(index, row)| {
            let mut item = boxed(0.4, cx).items_start()
                .w_full()
                .text_size(rems(0.875))
                .child(format!("{}{}", row.name, if row.current { tr(" · This device") } else { "" }))
                .child(text(row.state, true, cx))
                .child(layout::code(row.code.clone(), cx));
            if let Some((label, revoke)) = row.revoke.clone() {
                let expected = s.clone();
                let (name, code) = (row.name.clone(), row.code.clone());
                item = item.child(
                    ui::small_button(gpui::ElementId::NamedInteger(id.into(), index as u64), None, label)
                        .outline()
                        .disabled(disabled)
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.revoke(expected.clone(), &name, &code, revoke.clone(), window, cx)
                        })),
                );
            }
            item
        }))
    }

    fn revoke(&mut self, expected: Status, name: &str, code: &str, revoke: Revoke, window: &mut Window, cx: &mut Context<Self>) {
        match revoke {
            Revoke::Account(selection) => {
                let detail = message("{0}\n{1}\n\nYou will authenticate again in your system browser. This blocks future cloud access. Keys and data already saved on the device cannot be recalled. Remove its public keys from your SSH servers separately.", &[&name, &code]);
                self.confirm(tr("Revoke this device?"), &detail, tr("Authenticate and revoke"), window, cx, move |view, cx| {
                    view.browser_action(expected, cx, |operation| SyncAction::RevokeAccount(selection, operation));
                });
            }
            Revoke::Member(selection) => {
                let detail = message("{0}\n{1}\n\nThis blocks future cloud access and requires encryption key rotation. Keys or data already saved on the device cannot be recalled. Access to your SSH servers requires removing its keys from those servers separately.", &[&name, &code]);
                self.confirm(tr("Revoke this device?"), &detail, tr("Revoke device"), window, cx, move |view, cx| {
                    view.run(expected, SyncAction::RevokeMembership(selection), cx)
                });
            }
        }
    }

    /// The account's access list and, under its own disclosure, the encryption membership.
    pub(super) fn device_controls(&mut self, mut area: gpui::Div, s: &Status, net: bool, cx: &mut Context<Self>) -> gpui::Div {
        if s.account_authenticated || s.has_session {
            let expected = s.clone();
            let rows = self.account_rows();
            area = area
                .child(subheading(tr("Account access")))
                .child(text(tr("You can block a device's cloud access by authenticating again in your browser. A new device still needs your sync password to unlock the encrypted library."), true, cx))
                .children(rows.map(|rows| self.device_list("account-device", rows, s, net, cx)))
                .children(self.account_error.clone().map(|error| list_error(error, cx)))
                .child(
                    ui::small_button("account-devices", None, tr("Refresh account devices"))
                        .outline()
                        .disabled(net || !s.account_authenticated)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.accounts = None;
                            view.run(expected.clone(), SyncAction::AccountDevices, cx);
                        })),
                )
                .children(self.account_notice.clone().map(|outcome| revocation(outcome, cx)));
        }
        if !(s.has_session && s.root_fingerprint.is_some()) {
            return area;
        }
        let open = self.membership_open;
        let view = cx.weak_entity();
        area = area.child(disclosure("sync-membership", tr("Encryption membership details"), open, 0.875, move |_, cx| {
            let _ = view.update(cx, |view, cx| {
                view.membership_open = !view.membership_open;
                // The membership is read when its details open, as the web interface reads it, and again when the list shown is
                // older than the web interface keeps it.
                if view.membership_open && (view.membership.is_none() || super::stale(view.membership_read)) {
                    view.membership = None;
                    view.member_error = None;
                }
                view.follow_up(cx);
                cx.notify();
            });
        }, cx));
        if !open {
            return area;
        }
        let expected = s.clone();
        let revocable = matches!(s.phase.as_str(), "enrolled" | "active" | "rekey");
        let rows = self.member_rows();
        // The web interface's order: the list, how a revocation went, why the list could not be read, the refresh button, the
        // note on connecting a device, and a failed revocation.
        let (notice, failure) = match self.member_notice.clone() {
            Some((message, false)) => (Some(message), None),
            Some((message, true)) => (None, Some(message)),
            None => (None, None),
        };
        area.child(subheading(tr("Devices")))
            .children(rows.map(|rows| self.device_list("member-device", rows, s, net || !revocable, cx)))
            .children(notice.map(|notice| text(notice, false, cx)))
            .children(self.member_error.clone().map(|error| list_error(error, cx)))
            .child(
                ui::small_button("trusted-devices", None, tr("Refresh devices"))
                    .outline()
                    .disabled(net)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.membership = None;
                        view.run(expected.clone(), SyncAction::MembershipDevices, cx);
                    })),
            )
            .child(text(tr("To connect another device, sign in to the same account and enter your sync unlock password on that device."), true, cx))
            .children(failure.map(|error| list_error(error, cx)))
    }
}

/// A device list's own problem, in the destructive colour the web interface gives it.
fn list_error(message: String, cx: &App) -> gpui::Div {
    div().w_full().text_size(rems(0.875)).text_color(cx.theme().danger).child(message)
}

/// How a revocation went: a plain line when it went through or is pending, the list's problem colour when it failed.
fn revocation((message, failed): (String, bool), cx: &App) -> gpui::Div {
    if failed { list_error(message, cx) } else { text(message, false, cx) }
}
