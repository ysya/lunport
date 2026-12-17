use crate::i18n::tr;
use super::layout::{action, actions};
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
            saved: if matches!(edit, Edit::NewHost(_) | Edit::Duplicate(_)) {
                Some(Ok(false))
            } else {
                None
            },
            input: None,
            remove: false,
            retry: None,
        }
    }
    /// Whether saving would set or remove the host's password.
    pub(super) fn pending(&self) -> bool {
        self.input.is_some() || self.remove
    }
    pub(super) fn change(&self, cx: &App) -> Result<PasswordChange, &'static str> {
        if let Some(input) = &self.input {
            let value = input.read(cx).value();
            if value.is_empty() {
                return Err(tr("Enter a password or cancel the change."));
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
        let key = &self.fields.key;
        if let Some(group) = self.details.as_ref().and_then(|d| d.group_auth()) {
            return group == Some(AuthKind::Password);
        }
        match key.read(cx).selected_value() {
            Some(HostAuthentication::Password) => true,
            Some(HostAuthentication::Keep) => {
                matches!(&self.edit, Edit::Host(h) | Edit::Duplicate(h) if h.own_auth == AuthKind::Password)
            }
            _ => false,
        }
    }
    pub(super) fn password_controls(&self, form: Div, cx: &mut Context<Self>) -> Div {
        let column = div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .child(ui::field_label(tr("Host password")))
            .child(ui::hint(
                match &self.password.saved {
                    Some(Ok(true)) => tr("A password is saved for this host."),
                    Some(Ok(false)) => tr("Lunport will ask for a password on connection."),
                    Some(Err(_)) => tr("Saved password status is unavailable."),
                    None => tr("Checking saved password…"),
                },
                cx,
            ));
        let column = if let Some(input) = &self.password.input {
            column.child(ui::field(
                tr("New password"),
                ui::field_size(Input::new(input)).disabled(self.saving),
            ))
        } else if self.password.remove {
            column.child(ui::hint(
                tr("The saved password will be removed when you save."),
                cx,
            ))
        } else {
            let mut choices = actions().child(
                action("set-host-password", tr("Save or replace password"))
                    .disabled(self.saving)
                    .on_click(cx.listener(|v, _, w, cx| {
                        v.password.input = Some(cx.new(|cx| InputState::new(w, cx).masked(true)));
                        cx.notify();
                    })),
            );
            if matches!(self.password.saved, Some(Ok(true))) {
                choices = choices.child(
                    action("clear-host-password", tr("Remove saved password…"))
                        .disabled(self.saving)
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.ask(
                                tr("Remove the saved password?"),
                                tr("Saving the host clears its stored password. An encrypted library syncs the removal to your other devices."),
                                tr("Remove on save"),
                                window,
                                cx,
                                |view, cx| {
                                    view.password.remove = true;
                                    cx.notify();
                                },
                            );
                        })),
                );
            }
            return form.child(column.child(choices));
        };
        form.child(
            column.child(
                actions().child(
                    Button::new("keep-host-password")
                        .ghost()
                        .small()
                        .label(tr("Cancel password change"))
                        .disabled(self.saving)
                        .on_click(cx.listener(|v, _, _, cx| {
                            v.password.input = None;
                            v.password.remove = false;
                            cx.notify();
                        })),
                ),
            ),
        )
    }

    /// What is left to decide once the host is saved and its password change failed.
    pub(super) fn password_recovery(&self, cx: &mut Context<Self>) -> Div {
        let mut body = ui::form_box(tr("Host saved"), cx).child(ui::hint(
            tr("The password change could not be applied."),
            cx,
        ));
        if let Some(input) = &self.password.input {
            body = body.child(ui::field_size(Input::new(input)).disabled(self.saving));
        }
        body.child(
            actions()
                .child(
                    Button::new("retry-password")
                        .primary()
                        .small()
                        .label(tr("Retry password change"))
                        .disabled(self.saving)
                        .on_click(cx.listener(|v, _, _, cx| v.submit(false, cx))),
                )
                .child(
                    action("discard-password", tr("Discard password change"))
                        .disabled(self.saving)
                        .on_click(cx.listener(|_, _, _, cx| cx.emit(Saved))),
                ),
        )
    }
}
