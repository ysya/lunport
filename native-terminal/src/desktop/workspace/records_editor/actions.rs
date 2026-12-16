use super::layout::{action, actions};
use super::*;
use gpui::{ClipboardItem, PromptLevel};

#[derive(Clone)]
enum HostAction {
    ForgetIdentity,
    Delete,
    Move(Option<GroupView>),
}

impl RecordsEditor {
    /// The Group a saved host is in. Choosing another offers the move, which is its own change and not part of saving.
    pub(super) fn group_control(&self, form: Div, cx: &mut Context<Self>) -> Div {
        if let (Edit::NewHost(_), Some(group)) = (&self.edit, &self.group) {
            return form.child(ui::field(
                "Group",
                ui::field_size(Select::new(group).placeholder("Choose an available Group"))
                    .disabled(self.saving),
            ));
        }
        let (Edit::Host(host), Some(group)) = (&self.edit, &self.group) else {
            return form;
        };
        let selected = group.read(cx).selected_value().cloned();
        let changed = selected
            .as_ref()
            .is_some_and(|g| g.as_ref().map(|v| &v.group.id) != host.group_id.as_ref());
        form.child(ui::field(
            "Group",
            div()
                .flex()
                .items_center()
                .gap(rems(0.5))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(ui::field_size(Select::new(group)).disabled(self.saving)),
                )
                .when(changed, |row| {
                    row.child(
                        action("move-host-group", "Move host…")
                            .disabled(self.saving)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if let Some(target) = selected.clone() {
                                    this.confirm_host(HostAction::Move(target), window, cx);
                                }
                            })),
                    )
                }),
        ))
    }

    /// The server key a saved host is trusted by, and the ways to verify, copy and forget it.
    pub(super) fn identity_box(&self, cx: &mut Context<Self>) -> Div {
        let mut form = ui::form_box("Server identity", cx);
        let Edit::Host(host) = &self.edit else {
            return form;
        };
        let mut buttons = actions().child(self.verify_button(cx));
        match host.fingerprint() {
            Some((algorithm, fingerprint)) => {
                let fingerprint = fingerprint.to_owned();
                form = form
                    .child(
                        div()
                            .font_family(ui::mono(cx))
                            .text_size(rems(0.75))
                            .child(fingerprint.clone()),
                    )
                    .child(ui::hint(
                        format!(
                            "{}:{} · {algorithm}",
                            host.effective_address, host.effective_port
                        ),
                        cx,
                    ));
                buttons = buttons
                    .child(
                        action("copy-host-fingerprint", "Copy fingerprint").on_click(
                            move |_, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    fingerprint.clone(),
                                ))
                            },
                        ),
                    )
                    .child(
                        action("forget-host-identity", "Forget server identity…")
                            .disabled(self.saving)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.confirm_host(HostAction::ForgetIdentity, window, cx)
                            })),
                    );
            }
            None => form = form.child(ui::hint("No server key has been verified yet.", cx)),
        }
        form = form
            .child(ui::hint(
                "Compare the server fingerprint in Lunport before login. No remote command is run.",
                cx,
            ))
            .child(buttons);
        self.ssh_status(form, cx)
    }

    /// What removes the saved host.
    pub(super) fn manage_box(&self, cx: &mut Context<Self>) -> Option<Div> {
        let Edit::Host(host) = &self.edit else {
            return None;
        };
        Some(
            ui::form_box("Manage host", cx)
                .child(
                    actions().child(
                        action("delete-host", "Delete host…")
                            .disabled(self.saving)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.confirm_host(HostAction::Delete, window, cx)
                            })),
                    ),
                )
                .child(ui::hint(format!("Host ID: {}", host.id), cx).font_family(ui::mono(cx))),
        )
    }

    fn confirm_host(&mut self, action: HostAction, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let Edit::Host(host) = &self.edit else {
            return;
        };
        let (title, detail, button) = match &action {
            HostAction::Move(_) => (
                "Move this saved host?",
                format!(
                    "Move {} to {} and retain its current effective connection settings. Unsaved edits in this tab will be discarded.",
                    host.draft.alias,
                    self.group.as_ref()
                        .and_then(|group| group.read(cx).selected_item())
                        .map(SelectItem::title)
                        .unwrap_or_else(|| "Ungrouped".into())
                ),
                "Move host",
            ),
            HostAction::ForgetIdentity => {
                let Some((_, fingerprint)) = host.fingerprint() else {
                    return;
                };
                (
                    "Forget this server identity?",
                    format!(
                        "{}:{}\n{fingerprint}\nVerify the fingerprint on the next connection.",
                        host.effective_address, host.effective_port
                    ),
                    "Forget identity",
                )
            }
            // The same question as the host's card asks, which says itself whether the change syncs.
            HostAction::Delete => {
                let (title, detail) = crate::connections::delete_host_question(&host.draft.alias, host.shared);
                (title, detail, "Delete host")
            }
        };
        let detail = if !matches!(action, HostAction::Delete)
            && (host.shared
                || matches!(&action, HostAction::Move(Some(g)) if matches!(g.group.scope, lunport_service::desktop_core::groups::HostScope::Space {..})))
        {
            format!("{detail}\nThis change syncs to your other devices.")
        } else {
            detail
        };
        let answer = window.prompt(
            PromptLevel::Warning,
            title,
            Some(&detail),
            &["Cancel", button],
            cx,
        );
        let host = host.clone();
        let core = self.core.clone();
        self.saving = true;
        self.error = None;
        cx.spawn(async move |this, cx| {
            let result = if answer.await.ok() == Some(1) {
                Some(
                    cx.background_executor()
                        .spawn(async move {
                            match action {
                                HostAction::ForgetIdentity => core.forget_host_identity(&host),
                                HostAction::Delete => core.delete_host(&host),
                                HostAction::Move(target) => {
                                    core.move_host_to_group(&host, target.as_ref())
                                }
                            }
                        })
                        .await,
                )
            } else {
                None
            };
            let _ = this.update(cx, |this, cx| this.finish_action(result, cx));
        })
        .detach();
        cx.notify();
    }

    pub(super) fn finish_action(
        &mut self,
        result: Option<Result<(), String>>,
        cx: &mut Context<Self>,
    ) {
        self.saving = false;
        match result {
            Some(Ok(())) => cx.emit(Saved),
            Some(Err(error)) => self.error = Some(error),
            None => {}
        }
        cx.notify();
    }
}
