use super::*;

impl SyncDocument {
    pub(super) fn account_controls(
        &mut self,
        mut form: gpui::Div,
        s: &Status,
        net: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let busy = self.busy();
        if let Some(op) = self.browser.clone() {
            form = form.child(button(
                "cancel-login",
                "Cancel browser authentication",
                false,
                cx,
                move |_, _, _| op.cancel(),
            ));
        } else if !s.configured || !s.account_authenticated || !s.has_session {
            let service = s.service.clone().unwrap_or_else(|| {
                self.service
                    .read(cx)
                    .value()
                    .trim()
                    .trim_end_matches('/')
                    .into()
            });
            if !s.configured && s.service.is_none() {
                form = form
                    .child("Account service")
                    .child(Input::new(&self.service).disabled(busy));
            }
            if s.configured {
                let expected = s.clone();
                form = form.child(button(
                    "sign-in",
                    "Sign in again",
                    net,
                    cx,
                    move |v, w, cx| v.request_login(expected.clone(), service.clone(), None, w, cx),
                ));
            } else {
                form = form.child("Signing in enables encrypted sync for saved passwords and managed SSH private keys.");
                let expected = s.clone();
                // Read the current field when clicked, even if editing did not re-render the parent document.
                form = form.child(button(
                    "discover",
                    "Check sign-in methods",
                    net,
                    cx,
                    move |v, _, cx| {
                        let origin = expected.service.clone().unwrap_or_else(|| {
                            v.service
                                .read(cx)
                                .value()
                                .trim()
                                .trim_end_matches('/')
                                .into()
                        });
                        v.methods = None;
                        v.run(expected.clone(), SyncAction::Discover(origin), cx);
                    },
                ));
                if let Some((origin, passkey, oidc)) =
                    self.methods.clone().filter(|m| m.0 == service)
                {
                    for (supported, label, method) in [
                        (
                            passkey,
                            "Sign in and sync with Passkey",
                            LoginMethod::Passkey,
                        ),
                        (oidc, "Sign in and sync with provider", LoginMethod::Oidc),
                    ] {
                        if supported {
                            let expected = s.clone();
                            let origin = origin.clone();
                            form = form.child(button(label, label, net, cx, move |v, w, cx| {
                                let current = expected.service.clone().unwrap_or_else(|| {
                                    v.service
                                        .read(cx)
                                        .value()
                                        .trim()
                                        .trim_end_matches('/')
                                        .into()
                                });
                                if current == origin {
                                    v.request_login(
                                        expected.clone(),
                                        origin.clone(),
                                        Some(method),
                                        w,
                                        cx,
                                    );
                                } else {
                                    v.methods = None;
                                    v.error =
                                        Some("Check sign-in methods for the new address.".into());
                                    cx.notify();
                                }
                            }));
                        }
                    }
                }
            }
        }
        if matches!(
            s.automatic_phase,
            "password_setup" | "password_recovery" | "password_unlock"
        ) {
            let (first, second) = self.passwords.get_or_insert_with(|| {
                (
                    cx.new(|cx| InputState::new(window, cx).masked(true)),
                    cx.new(|cx| InputState::new(window, cx).masked(true)),
                )
            });
            let setup = s.automatic_phase == "password_setup";
            form = form
                .child("Sync unlock password")
                .child(Input::new(first).disabled(net));
            if setup {
                form = form.child("Confirm sync unlock password").child(Input::new(second).disabled(net))
                    .child("Use at least 12 characters and save this password. Account sign-in cannot recover it.");
            }
            let expected = s.clone();
            let label = match s.automatic_phase {
                "password_setup" => "Set password and sync",
                "password_recovery" => "Reconnect and sync",
                _ => "Unlock and sync",
            };
            form = form.child(button(
                "submit-password",
                label,
                net,
                cx,
                move |v, _, cx| v.submit_password(expected.clone(), cx),
            ));
        }
        if s.has_session && !s.automatic_sync {
            let expected = s.clone();
            form = form.child(button("enable-automatic", "Enable automatic sync…", net, cx, move |v, w, cx| {
                let expected = expected.clone();
                v.confirm("Enable automatic encrypted sync?", "Sync this library, including saved passwords and managed SSH private keys, to your approved devices.", "Enable sync", w, cx, move |v, cx| v.run(expected, SyncAction::EnableAutomatic, cx));
            }));
        }
        if s.has_session || s.account_authenticated {
            let expected = s.clone();
            form = form.child(button(
                "refresh-account",
                "Refresh account",
                net,
                cx,
                move |v, _, cx| v.run(expected.clone(), SyncAction::RefreshAccount, cx),
            ));
            if s.has_session && (s.automatic_phase == "ready" || s.error.is_some()) {
                let expected = s.clone();
                form = form.child(button(
                    "sync-now",
                    "Sync now",
                    net || s.syncing,
                    cx,
                    move |v, _, cx| v.run(expected.clone(), SyncAction::SyncNow, cx),
                ));
            }
        }
        self.separate_controls(form, s, window, cx)
    }
}
