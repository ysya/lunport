use super::*;

impl SyncDocument {
    pub(super) fn device_controls(
        &self,
        mut form: gpui::Div,
        s: &Status,
        net: bool,
        cx: &Context<Self>,
    ) -> gpui::Div {
        if s.account_authenticated {
            let expected = s.clone();
            form = form.child(button(
                "account-devices",
                "List account devices",
                net,
                cx,
                move |v, _, cx| {
                    v.accounts = None;
                    v.run(expected.clone(), SyncAction::AccountDevices, cx);
                },
            ));
        }
        if let Some(registry) = &self.accounts {
            form = form.child("Account cloud access");
            for d in &registry.devices {
                let current = if d.current { " · This device" } else { "" };
                form = form.child(format!(
                    "{}{} · {}\n{}",
                    d.name.escape_debug(),
                    current,
                    d.state,
                    d.id
                ));
                if d.state != "revoked" || registry.barrier_pending {
                    let selection = AccountSelection {
                        device: d.id.clone(),
                        authorization_epoch: registry.authorization_epoch.clone(),
                        created_at_ms: d.created_at_ms.clone(),
                    };
                    let expected = s.clone();
                    let detail = format!(
                        "{}{}\n{}\n\nAuthenticate again in your browser to block this device’s future cloud access. Saved keys and data stay on the device. Remove its SSH keys from your servers separately.",
                        d.name.escape_debug(),
                        current,
                        d.id
                    );
                    form = form.child(button(
                        SharedString::from(format!("account-{}", d.id)),
                        "Revoke account access…",
                        net,
                        cx,
                        move |v, w, cx| {
                            let (expected, selection) = (expected.clone(), selection.clone());
                            v.confirm(
                                "Revoke account access?",
                                &detail,
                                "Authenticate and revoke",
                                w,
                                cx,
                                move |v, cx| {
                                    v.browser_action(expected, cx, |op| {
                                        SyncAction::RevokeAccount(selection, op)
                                    });
                                },
                            );
                        },
                    ));
                }
            }
        }
        if s.has_session && s.root_fingerprint.is_some() {
            let expected = s.clone();
            form = form.child(button(
                "trusted-devices",
                "List encryption members",
                net,
                cx,
                move |v, _, cx| {
                    v.membership = None;
                    v.run(expected.clone(), SyncAction::MembershipDevices, cx);
                },
            ));
        }
        if let Some(registry) = &self.membership {
            form = form.child("Encryption membership");
            for d in &registry.devices {
                let current = if d.current { " · This device" } else { "" };
                form = form.child(format!(
                    "{}{} · {}\n{}",
                    d.name.escape_debug(),
                    current,
                    d.state,
                    d.fingerprint
                ));
                if !d.current
                    && matches!(d.state.as_str(), "approved" | "access_blocked")
                    && matches!(s.phase.as_str(), "enrolled" | "active" | "rekey")
                {
                    let selection = MembershipSelection {
                        device: d.id.clone(),
                        fingerprint: d.fingerprint.clone(),
                        membership_head: registry.membership_head.clone(),
                        authorization_epoch: registry.authorization_epoch.clone(),
                    };
                    let expected = s.clone();
                    let detail = format!(
                        "{}\n{}\n\nThis blocks future cloud access and requires encryption key rotation. Saved keys and data stay on the device. Remove its SSH keys from your servers separately.",
                        d.name.escape_debug(),
                        d.fingerprint
                    );
                    form = form.child(button(
                        SharedString::from(format!("member-{}", d.id)),
                        "Revoke encryption member…",
                        net,
                        cx,
                        move |v, w, cx| {
                            let (expected, selection) = (expected.clone(), selection.clone());
                            v.confirm(
                                "Revoke this encryption member?",
                                &detail,
                                "Revoke device",
                                w,
                                cx,
                                move |v, cx| {
                                    v.run(expected, SyncAction::RevokeMembership(selection), cx)
                                },
                            );
                        },
                    ));
                }
            }
        }
        form
    }
}
