use super::*;
use gpui::{ClipboardItem, PathPromptOptions, PromptLevel};

#[derive(Clone)]
enum HostAction {
    ForgetIdentity,
    Delete,
    Move(Option<GroupView>),
}

impl RecordsEditor {
    pub(super) fn record_actions(&self, mut form: gpui::Div, cx: &mut Context<Self>) -> gpui::Div {
        match &self.edit {
            Edit::Host(host) => {
                if let Some(group) = &self.group {
                    form = form
                        .child("Group")
                        .child(Select::new(group).disabled(self.saving));
                    let selected = group.read(cx).selected_value().cloned();
                    let changed = selected
                        .as_ref()
                        .is_some_and(|g| g.as_ref().map(|v| &v.group.id) != host.group_id.as_ref());
                    form = form.child(
                        Button::new("move-host-group")
                            .label("Move host…")
                            .disabled(self.saving || !changed)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if let Some(target) = selected.clone() {
                                    this.confirm_host(HostAction::Move(target), window, cx);
                                }
                            })),
                    );
                }
                if let Some((algorithm, fingerprint)) = host.fingerprint() {
                    let fingerprint = fingerprint.to_owned();
                    form = form
                        .child("Trusted server identity")
                        .child(format!(
                            "{}:{} · {algorithm}",
                            host.effective_address, host.effective_port
                        ))
                        .child(fingerprint.clone())
                        .child(
                            Button::new("copy-host-fingerprint")
                                .label("Copy fingerprint")
                                .on_click(move |_, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        fingerprint.clone(),
                                    ))
                                }),
                        )
                        .child(
                            Button::new("forget-host-identity")
                                .label("Forget server identity…")
                                .disabled(self.saving)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.confirm_host(HostAction::ForgetIdentity, window, cx)
                                })),
                        );
                }
                form.child(
                    Button::new("delete-host")
                        .label("Delete saved host…")
                        .disabled(self.saving)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.confirm_host(HostAction::Delete, window, cx)
                        })),
                )
            }
            Edit::Key(key) => {
                let public = key.public_key().to_owned();
                form.child(
                    Button::new("copy-public-key")
                        .label("Copy public key")
                        .on_click(move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(public.clone()))
                        }),
                )
            }
            Edit::NewKey => form.child(
                Button::new("choose-key-file")
                    .label("Import from file…")
                    .disabled(self.saving)
                    .on_click(cx.listener(|this, _, _, cx| this.import_file(cx))),
            ),
            Edit::NewHost => form,
        }
    }

    fn confirm_host(&mut self, action: HostAction, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let Edit::Host(host) = &self.edit else {
            return;
        };
        let (title, detail, button) = match &action {
            HostAction::Move(target) => (
                "Move this saved host?",
                format!(
                    "Move {} to {} and retain its current effective connection settings. Unsaved edits in this tab will be discarded.",
                    host.draft.alias,
                    target
                        .as_ref()
                        .map(|g| g.group.payload.name.as_str())
                        .unwrap_or("No Group")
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
            HostAction::Delete => (
                "Delete this saved host?",
                format!(
                    "{}\nThe saved connection and its route will be removed.",
                    host.draft.alias
                ),
                "Delete host",
            ),
        };
        let detail = if host.shared
            || matches!(&action, HostAction::Move(Some(g)) if matches!(g.group.scope, lunport_service::desktop_core::groups::HostScope::Space {..}))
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

    fn import_file(&mut self, cx: &mut Context<Self>) {
        if self.saving || !matches!(self.edit, Edit::NewKey) {
            return;
        }
        let Fields::Key(name) = &self.fields else {
            return;
        };
        let name = name.read(cx).value().trim().to_owned();
        if name.is_empty() {
            self.error = Some("Enter a key name before selecting the private key file.".into());
            cx.notify();
            return;
        }
        self.saving = true;
        self.error = None;
        let core = self.core.clone();
        let destination = self.key_destination.clone();
        let chosen = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Import OpenSSH private key".into()),
        });
        cx.spawn(async move |this, cx| {
            let result = match chosen.await {
                Ok(Ok(Some(paths))) if paths.len() == 1 => Some(
                    cx.background_executor()
                        .spawn(async move { core.import_key_file(&name, &paths[0], &destination) })
                        .await,
                ),
                Ok(Ok(_)) => None,
                _ => Some(Err("Could not open the file picker.".into())),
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
