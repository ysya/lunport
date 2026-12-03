use super::*;
use lunport_service::desktop_core::AuthKind;
pub(super) enum PasswordChange {
    Keep,
    Set(HostPasswordValue),
    Remove,
}
impl PasswordChange {
    pub fn apply(
        self,
        core: &DesktopCore,
        target: HostPasswordTarget,
    ) -> Option<HostPasswordTarget> {
        let value = match self {
            Self::Keep => return None,
            Self::Set(s) => Some(s),
            Self::Remove => None,
        };
        core.change_host_password(&target, value)
            .err()
            .map(|_| target)
    }
}
pub(super) struct PasswordEditor {
    saved: Option<Result<bool, String>>,
    input: Option<Entity<InputState>>,
    remove: bool,
    pub retry: Option<HostPasswordTarget>,
}
impl PasswordEditor {
    pub(super) fn new(
        edit: &Edit,
        core: Arc<DesktopCore>,
        cx: &mut Context<RecordsEditor>,
    ) -> Self {
        let host = match edit {
            Edit::Host(h) => Some(h.clone()),
            _ => None,
        };
        if let Some(h) = host {
            let work = cx
                .background_executor()
                .spawn(async move { core.host_password_status(&h) });
            cx.spawn(async move |v, cx| {
                let result = work.await;
                let _ = v.update(cx, |v, cx| {
                    v.password.saved = Some(result);
                    cx.notify();
                });
            })
            .detach();
        }
        Self {
            saved: if matches!(edit, Edit::NewHost) {
                Some(Ok(false))
            } else {
                None
            },
            input: None,
            remove: false,
            retry: None,
        }
    }
    pub(super) fn change(&self, cx: &App) -> Result<PasswordChange, &'static str> {
        if let Some(input) = &self.input {
            let value = input.read(cx).value();
            if value.is_empty() {
                return Err("Enter a password or cancel the change.");
            }
            return Ok(PasswordChange::Set(HostPasswordValue::new(
                value.to_string(),
            )));
        }
        Ok(if self.remove {
            PasswordChange::Remove
        } else {
            PasswordChange::Keep
        })
    }
}
impl RecordsEditor {
    pub(super) fn password_visible(&self, cx: &App) -> bool {
        let Fields::Host { key, .. } = &self.fields else {
            return false;
        };
        if let Some(group) = self.details.as_ref().and_then(|d| d.group_auth()) {
            return group == Some(AuthKind::Password);
        }
        match key.read(cx).selected_value() {
            Some(HostAuthentication::Password) => true,
            Some(HostAuthentication::Keep) => {
                matches!(&self.edit, Edit::Host(h) if h.own_auth == AuthKind::Password)
            }
            _ => false,
        }
    }
    pub(super) fn password_controls(
        &self,
        mut form: gpui::Div,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        form = form
            .child("Host password")
            .child(match &self.password.saved {
                Some(Ok(true)) => "A password is saved for this host.",
                Some(Ok(false)) => "Lunport will ask for a password on connection.",
                Some(Err(_)) => "Saved password status is unavailable.",
                None => "Checking saved password…",
            });
        if let Some(input) = &self.password.input {
            form = form
                .child("New password")
                .child(Input::new(input).disabled(self.saving));
        } else if self.password.remove {
            form = form.child("The saved password will be removed when you save.");
        } else {
            form = form.child(
                Button::new("set-host-password")
                    .label("Save or replace password")
                    .disabled(self.saving)
                    .on_click(cx.listener(|v, _, w, cx| {
                        v.password.input = Some(cx.new(|cx| InputState::new(w, cx).masked(true)));
                        cx.notify();
                    })),
            );
            if matches!(self.password.saved, Some(Ok(true))) {
                form = form.child(Button::new("clear-host-password")
                    .label("Remove saved password…")
                    .disabled(self.saving)
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.ask(
                            "Remove the saved password?",
                            "Saving the host clears its stored password. An encrypted library syncs the removal to your other devices.",
                            "Remove on save", window, cx,
                            |view, cx| {view.password.remove = true; cx.notify();}
                        );
                    })));
            }
            return form;
        }
        form.child(
            Button::new("keep-host-password")
                .label("Cancel password change")
                .disabled(self.saving)
                .on_click(cx.listener(|v, _, _, cx| {
                    v.password.input = None;
                    v.password.remove = false;
                    cx.notify();
                })),
        )
    }
    pub(super) fn password_recovery(
        &self,
        mut body: gpui::Div,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        body = body.child("Host saved. The password change could not be applied.");
        if let Some(i) = &self.password.input {
            body = body.child(Input::new(i).disabled(self.saving));
        }
        body.child(
            Button::new("retry-password")
                .label("Retry password change")
                .disabled(self.saving)
                .on_click(cx.listener(|v, _, _, cx| v.submit(cx))),
        )
        .child(
            Button::new("discard-password")
                .label("Discard password change")
                .disabled(self.saving)
                .on_click(cx.listener(|_, _, _, cx| cx.emit(Saved))),
        )
    }
}
pub(super) struct KeyOptions {
    algorithm: Choices<KeyAlgorithm>,
    comment: Entity<InputState>,
    passphrase: Entity<InputState>,
}
impl KeyOptions {
    pub fn new(w: &mut Window, cx: &mut Context<RecordsEditor>) -> Self {
        Self {
            algorithm: choices(
                [
                    ("Ed25519", KeyAlgorithm::Ed25519),
                    ("RSA 3072", KeyAlgorithm::Rsa3072),
                    ("RSA 4096", KeyAlgorithm::Rsa4096),
                    ("ECDSA P-256", KeyAlgorithm::EcdsaP256),
                ],
                Some(&KeyAlgorithm::Ed25519),
                w,
                cx,
            ),
            comment: field("", w, cx),
            passphrase: cx.new(|cx| InputState::new(w, cx).masked(true)),
        }
    }
    pub fn algorithm(&self, cx: &App) -> KeyAlgorithm {
        self.algorithm
            .read(cx)
            .selected_value()
            .copied()
            .unwrap_or(KeyAlgorithm::Ed25519)
    }
    pub fn comment(&self, cx: &App) -> String {
        self.comment.read(cx).value().to_string()
    }
    pub fn passphrase(&self, cx: &App) -> Option<HostPasswordValue> {
        let s = self.passphrase.read(cx).value();
        (!s.is_empty()).then(|| HostPasswordValue::new(s.to_string()))
    }
    pub fn render(&self, busy: bool) -> gpui::Div {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child("Key algorithm")
            .child(Select::new(&self.algorithm).disabled(busy))
            .child("Comment (optional)")
            .child(Input::new(&self.comment).disabled(busy))
            .child("Passphrase (optional)")
            .child(Input::new(&self.passphrase).disabled(busy))
    }
}
