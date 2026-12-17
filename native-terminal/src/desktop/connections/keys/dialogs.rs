//! The Keys page's dialogs as the web interface lays them out: the one that generates or imports a key, and those that rename and
//! delete one. The dialog that deploys a key's public half is in `deploy`.
use crate::i18n::tr;
use super::*;
use gpui::{PathPromptOptions, PromptLevel};
use gpui_component::{button::ButtonCustomVariant, checkbox::Checkbox};
use std::path::PathBuf;

/// The dialog in front of the Keys page.
pub(super) enum KeyDialog {
    Add(AddKey),
    Rename(RenameKey),
    Delete(DeleteKey),
    Deploy(Box<Deploy>),
}

pub(super) struct AddKey {
    /// Whether the dialog generates a key, rather than importing one.
    generate: bool,
    name: Entity<InputState>,
    /// Whether the key to import is pasted, rather than read from a file.
    paste: bool,
    /// The private key file chosen to import.
    path: Option<PathBuf>,
    /// The pasted private key, drawn only while the Paste key tab is chosen.
    private: Entity<InputState>,
    error: Option<String>,
    _watch: [gpui::Subscription; 2],
}

impl AddKey {
    /// Whether the dialog has what it imports: the chosen file, or pasted text, as the chosen tab says.
    fn has_source(&self, cx: &App) -> bool {
        if self.paste {
            !self.private.read(cx).value().trim().is_empty()
        } else {
            self.path.is_some()
        }
    }
}

pub(super) struct RenameKey {
    id: String,
    original: String,
    name: Entity<InputState>,
    error: Option<String>,
    _watch: gpui::Subscription,
}

pub(super) struct DeleteKey {
    id: String,
    name: String,
    /// The hosts that use the key, which a deletion leaves without it unless it is forced.
    hosts: Vec<String>,
    force: bool,
    error: Option<String>,
}

/// The dialog's widths: the web interface's `max-w-md`, `max-w-lg` and `max-w-xl`.
const NARROW: f32 = 28.;
const WIDE: f32 = 32.;
pub(super) const WIDEST: f32 = 36.;

/// A name field of a dialog, which redraws the dialog as it changes and submits it with Enter.
fn name_field(
    value: &str,
    placeholder: &'static str,
    submit: fn(&mut Connections, &mut Window, &mut Context<Connections>),
    window: &mut Window,
    cx: &mut Context<Connections>,
) -> (Entity<InputState>, gpui::Subscription) {
    let input = cx.new(|cx| {
        InputState::new(window, cx)
            .placeholder(placeholder)
            .default_value(value.to_owned())
    });
    let watch = cx.subscribe_in(
        &input,
        window,
        move |this, _, event: &InputEvent, window, cx| match event {
            InputEvent::Change => cx.notify(),
            InputEvent::PressEnter { .. } => submit(this, window, cx),
            _ => {}
        },
    );
    input.update(cx, |input, cx| input.focus(window, cx));
    (input, watch)
}

/// The button that closes a dialog, at its top right corner.
pub(super) fn close_button(
    id: &'static str,
    busy: bool,
    cx: &mut Context<Connections>,
) -> AnyElement {
    div()
        .absolute()
        .top(rems(0.5))
        .right(rems(0.5))
        .child(
            ui::icon_button(id, "close", tr("Close"))
                .disabled(busy)
                .on_click(cx.listener(|this, _, window, cx| this.close_key_dialog(window, cx))),
        )
        .into_any_element()
}

impl Connections {
    /// Opens the dialog that generates a key, or the one that imports one, with nothing filled in.
    pub(super) fn add_key(&mut self, generate: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.keys.busy {
            return;
        }
        let (name, watch) = name_field(
            "",
            "work_key",
            |this, _, cx| this.submit_add(cx),
            window,
            cx,
        );
        // Enter starts a new line of the key; the dialog is submitted with its button.
        let private = cx.new(|cx| {
            InputState::new(window, cx)
                .auto_grow(9, 15)
                .placeholder("-----BEGIN OPENSSH PRIVATE KEY-----")
        });
        let typed = cx.subscribe(&private, |this, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                this.set_add_error(None, cx);
                cx.notify();
            }
        });
        self.keys.dialog = Some(KeyDialog::Add(AddKey {
            generate,
            name,
            paste: false,
            path: None,
            private,
            error: None,
            _watch: [watch, typed],
        }));
        cx.notify();
    }

    /// Chooses where the key to import comes from: a file, or pasted text. The last error goes with the old choice.
    fn choose_key_source(&mut self, paste: bool, cx: &mut Context<Self>) {
        if self.keys.busy {
            return;
        }
        if let Some(KeyDialog::Add(add)) = &mut self.keys.dialog {
            add.paste = paste;
            add.error = None;
            cx.notify();
        }
    }

    /// The import dialog on its Paste key tab with the start of a key pasted, for a preview.
    #[cfg(debug_assertions)]
    pub(super) fn preview_pasted_key(&mut self, long: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.choose_key_source(true, cx);
        if let Some(KeyDialog::Add(add)) = &self.keys.dialog {
            let text = concat!(
                "-----BEGIN OPENSSH ",
                "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"
            );
            let text = if long {
                format!("{text}\n{}", "example-preview-key-line\n".repeat(20))
            } else {
                text.to_owned()
            };
            add.name
                .update(cx, |input, cx| input.set_value("work_key", window, cx));
            add.private
                .update(cx, |input, cx| input.set_value(text, window, cx));
        }
    }

    /// Whether the dialog that adds a key holds a name, a chosen file or a private key that closing it would clear.
    pub(in crate::connections) fn key_drafted(&self, cx: &App) -> bool {
        matches!(
            &self.keys.dialog,
            Some(KeyDialog::Add(add))
                if !add.name.read(cx).value().is_empty()
                    || add.path.is_some()
                    || !add.private.read(cx).value().is_empty()
        )
    }

    /// Closes the dialog in front, once its work has finished. A key draft with something in it asks first.
    pub(super) fn close_key_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.keys.busy {
            return;
        }
        if matches!(&self.keys.dialog, Some(KeyDialog::Deploy(deploy)) if deploy.busy()) {
            return;
        }
        if !self.key_drafted(cx) {
            self.keys.dialog = None;
            cx.notify();
            return;
        }
        // The editors' question, with what a key draft holds.
        let question = Question {
            detail: Some(
                tr("Your unsaved key name, file selection and private key input will be cleared. The source file stays in place.")
                    .into(),
            ),
            ..Question::discard()
        };
        let answer = window.prompt(PromptLevel::Warning, question.title, question.detail.as_deref(), &question.answers, cx);
        cx.spawn(async move |view, cx| {
            if answer.await.ok() == Some(1) {
                let _ = view.update(cx, |view, cx| {
                    if matches!(view.keys.dialog, Some(KeyDialog::Add(_))) {
                        view.keys.dialog = None;
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    /// Asks for the private key file to import. A key without a name takes the file's name when that is a valid key name.
    fn choose_key_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.keys.busy {
            return;
        }
        self.keys.busy = true;
        let chosen = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(tr("Choose an OpenSSH private key").into()),
        });
        cx.spawn_in(window, async move |view, cx| {
            let path = match chosen.await {
                Ok(Ok(Some(paths))) if paths.len() == 1 => Ok(paths.into_iter().next()),
                Ok(Ok(_)) => Ok(None),
                _ => Err(()),
            };
            let _ =
                view.update_in(cx, |view, window, cx| {
                    view.keys.busy = false;
                    let Some(KeyDialog::Add(add)) = &mut view.keys.dialog else {
                        return;
                    };
                    match path {
                        Ok(Some(path)) => {
                            let file = path
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned());
                            if let Some(file) = file.filter(|file| valid_name(file))
                                && add.name.read(cx).value().is_empty()
                            {
                                add.name
                                    .update(cx, |input, cx| input.set_value(file, window, cx));
                            }
                            add.path = Some(path);
                            add.error = None;
                        }
                        Ok(None) => {}
                        Err(()) => add.error = Some(
                            tr("Could not open the file picker. Try again or paste the private key.")
                                .into(),
                        ),
                    }
                    cx.notify();
                });
        })
        .detach();
        cx.notify();
    }

    fn submit_add(&mut self, cx: &mut Context<Self>) {
        let Some(KeyDialog::Add(add)) = &self.keys.dialog else {
            return;
        };
        let name = add.name.read(cx).value().trim().to_owned();
        if self.keys.busy || !valid_name(&name) || (!add.generate && !add.has_source(cx)) {
            return;
        }
        let generate = add.generate;
        let source = match (add.paste, add.path.clone()) {
            _ if generate => None,
            (true, _) => Some(Err(add.private.read(cx).value().to_string())),
            (false, path) => path.map(Ok),
        };
        let Some((core, snapshot)) = self.key_library(cx) else {
            self.set_add_error(
                Some(tr("Refresh this account before adding a key.").to_owned()),
                cx,
            );
            return;
        };
        let destination = snapshot.key_destination.clone();
        self.keys.busy = true;
        self.set_add_error(None, cx);
        let work = cx.background_executor().spawn(async move {
            match source {
                Some(Ok(path)) => core.import_key_file(&name, &path, &destination),
                Some(Err(text)) => core.import_key_text(&name, &text, &destination),
                None => core.generate_key_at(&name, &destination),
            }
        });
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |view, cx| {
                view.keys.busy = false;
                match result {
                    Ok(()) => {
                        view.keys.dialog = None;
                        view.refresh(cx);
                    }
                    Err(error) => view.set_add_error(
                        Some(action_error(
                            &error,
                            if generate {
                                tr("Could not generate the key. Retry when the workspace is available.")
                            } else {
                                tr("Could not import the key. Choose a readable OpenSSH private key (up to 1 MiB) and retry. Public keys, PuTTY and PEM formats are not supported.")
                            },
                        )),
                        cx,
                    ),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn set_add_error(&mut self, error: impl Into<Option<String>>, cx: &mut Context<Self>) {
        if let Some(KeyDialog::Add(add)) = &mut self.keys.dialog {
            add.error = error.into();
            cx.notify();
        }
    }

    /// Opens the dialog that renames the key `id`, with its name chosen.
    pub(super) fn rename_key(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(card) = self.cards_now().into_iter().find(|key| key.id == id) else {
            return;
        };
        if self.keys.busy {
            return;
        }
        let (name, watch) = name_field(
            &card.name,
            "",
            |this, window, cx| this.submit_rename(window, cx),
            window,
            cx,
        );
        self.keys.dialog = Some(KeyDialog::Rename(RenameKey {
            id: card.id,
            original: card.name,
            name,
            error: None,
            _watch: watch,
        }));
        cx.notify();
    }

    fn submit_rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(KeyDialog::Rename(rename)) = &self.keys.dialog else {
            return;
        };
        let name = rename.name.read(cx).value().trim().to_owned();
        if self.keys.busy || !valid_name(&name) || name == rename.original {
            return;
        }
        let failed = tr("Could not rename this key. It may have changed on another device. Refresh the workspace and try again.");
        let (Some((core, _)), Some(key)) = (self.key_library(cx), self.key_summary(&rename.id))
        else {
            self.set_rename_error(failed, cx);
            return;
        };
        self.keys.busy = true;
        if let Some(KeyDialog::Rename(rename)) = &mut self.keys.dialog {
            rename.error = None;
        }
        let work = cx
            .background_executor()
            .spawn(async move { core.rename_key(&key, &name) });
        cx.spawn_in(window, async move |view, cx| {
            let result = work.await;
            let _ = view.update_in(cx, |view, window, cx| {
                view.keys.busy = false;
                match result {
                    Ok(()) => {
                        view.keys.dialog = None;
                        view.keys
                            .search
                            .update(cx, |input, cx| input.set_value("", window, cx));
                        view.refresh(cx);
                    }
                    Err(_) => view.set_rename_error(failed, cx),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn set_rename_error(&mut self, error: &str, cx: &mut Context<Self>) {
        if let Some(KeyDialog::Rename(rename)) = &mut self.keys.dialog {
            rename.error = Some(error.to_owned());
            cx.notify();
        }
    }

    /// Opens the dialog that deletes the key `id`, naming the hosts that use it.
    pub(super) fn delete_key(&mut self, id: &str, _: &mut Window, cx: &mut Context<Self>) {
        let Some(card) = self.cards_now().into_iter().find(|key| key.id == id) else {
            return;
        };
        if self.keys.busy {
            return;
        }
        self.keys.dialog = Some(KeyDialog::Delete(DeleteKey {
            id: card.id,
            name: card.name,
            hosts: card.used_by,
            force: false,
            error: None,
        }));
        cx.notify();
    }

    /// Reviews what the deletion would leave without the key, then deletes it, forced when the dialog says so.
    fn submit_delete(&mut self, cx: &mut Context<Self>) {
        let Some(KeyDialog::Delete(delete)) = &self.keys.dialog else {
            return;
        };
        if self.keys.busy || (!delete.hosts.is_empty() && !delete.force) {
            return;
        }
        let force = delete.force;
        let (Some((core, _)), Some(key)) = (self.key_library(cx), self.key_summary(&delete.id))
        else {
            self.set_delete_error(
                action_error(
                    "",
                    tr("The key action could not be completed. Refresh the workspace and retry."),
                ),
                cx,
            );
            return;
        };
        self.keys.busy = true;
        if let Some(KeyDialog::Delete(delete)) = &mut self.keys.dialog {
            delete.error = None;
        }
        let work = cx.background_executor().spawn(async move {
            let review = core.review_key_deletion(&key)?;
            core.delete_reviewed_key(&review, force)
        });
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |view, cx| {
                view.keys.busy = false;
                match result {
                    Ok(()) => {
                        view.keys.dialog = None;
                        view.keys.selected = None;
                        view.refresh(cx);
                    }
                    Err(error) => view.set_delete_error(
                        action_error(&error, tr("The key action could not be completed. Refresh the workspace and retry.")),
                        cx,
                    ),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn set_delete_error(&mut self, error: String, cx: &mut Context<Self>) {
        if let Some(KeyDialog::Delete(delete)) = &mut self.keys.dialog {
            delete.error = Some(error);
            cx.notify();
        }
    }

    /// The keys the page lists now, as owned rows.
    fn cards_now(&self) -> Vec<KeyCard> {
        self.entries
            .as_ref()
            .map(|entries| self.key_cards(entries).to_vec())
            .unwrap_or_default()
    }

    pub(super) fn key_dialog(
        &self,
        dialog: &KeyDialog,
        entries: &Entries,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (id, width, parts) = match dialog {
            KeyDialog::Add(add) => ("key-add-dialog", WIDE, self.add_dialog(add, cx)),
            KeyDialog::Rename(rename) => {
                ("key-rename-dialog", NARROW, self.rename_dialog(rename, cx))
            }
            KeyDialog::Delete(delete) => {
                ("key-delete-dialog", NARROW, self.delete_dialog(delete, cx))
            }
            KeyDialog::Deploy(deploy) => (
                "key-deploy-dialog",
                WIDEST,
                self.deploy_dialog(deploy, entries, cx),
            ),
        };
        let view = cx.weak_entity();
        ui::layer(
            "key-layer",
            window,
            move |window, cx| {
                let _ = view.update(cx, |this, cx| this.close_key_dialog(window, cx));
            },
            ui::dialog(id, width, parts, cx).relative(),
        )
        .into_any_element()
    }

    fn add_dialog(&self, add: &AddKey, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let busy = self.keys.busy;
        let muted = cx.theme().muted_foreground;
        let mut body = ui::dialog_body("key-add-body").child(ui::field(
            tr("Key name"),
            ui::field_size(Input::new(&add.name)).disabled(busy),
        ));
        if !add.generate {
            let view = cx.weak_entity();
            let tabs = ui::tabs_with_disabled(
                "key-source",
                &[tr("From a file"), tr("Paste key")],
                usize::from(add.paste),
                busy,
                move |index, _, cx| {
                    let _ = view.update(cx, |this, cx| this.choose_key_source(index == 1, cx));
                },
                cx,
            );
            // Pasted text is drawn only while its tab is chosen.
            let content = if add.paste {
                div().pt(rems(0.5)).child(ui::field(
                    tr("Private key"),
                    Input::new(&add.private)
                        .min_h(rems(10.))
                        .max_h(rems(16.))
                        .text_size(rems(0.75))
                        .line_height(rems(1.))
                        .font_family(ui::mono(cx))
                        .disabled(busy),
                ))
            } else {
                let chosen = add.path.as_ref().map(|path| reveal(&path.display().to_string()));
                div()
                    .pt(rems(0.5))
                    .flex()
                    .flex_col()
                    .gap(rems(0.75))
                    .items_start()
                    .child(
                        ui::button(
                            "choose-key-file",
                            Some("folder-open"),
                            if chosen.is_some() { tr("Choose another file…") } else { tr("Choose a file…") },
                        )
                        .outline()
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, window, cx| this.choose_key_file(window, cx))),
                    )
                    .child(
                        div()
                            .font_family(ui::mono(cx))
                            .text_size(rems(0.75))
                            .text_color(muted)
                            .child(chosen.unwrap_or_else(|| tr("No file selected.").into())),
                    )
            };
            body = body.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.5))
                    .child(tabs)
                    .child(content)
                    .child(ui::hint(
                        tr("OpenSSH private keys, up to 1 MiB. Public keys (.pub), PuTTY and PEM formats are not supported."),
                        cx,
                    )),
            );
        }
        if let Some(error) = &add.error {
            body = body.child(task_error(error.clone(), cx));
        }
        let name = add.name.read(cx).value().trim().to_owned();
        let ready = valid_name(&name) && (add.generate || add.has_source(cx));
        let footer = ui::dialog_footer(
            div()
                .child(
                    ui::button("cancel-key", None, tr("Cancel"))
                        .outline()
                        .disabled(busy)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.close_key_dialog(window, cx)),
                        ),
                )
                .child(
                    ui::button(
                        "submit-key",
                        None,
                        if busy {
                            tr("Working…")
                        } else if add.generate {
                            tr("Generate")
                        } else {
                            tr("Import key")
                        },
                    )
                    .primary()
                    .disabled(busy || !ready)
                    .on_click(cx.listener(|this, _, _, cx| this.submit_add(cx))),
                ),
            cx,
        );
        vec![
            ui::dialog_header(
                if add.generate { tr("Generate Ed25519 key") } else { tr("Import private key") },
                Some(
                    match (self.key_library_mode().central, add.generate) {
                        (true, false) => tr("Copy a private key into your encrypted account vault. The source key stays in place."),
                        (true, true) => tr("Create an Ed25519 key in your encrypted account vault."),
                        (false, false) => tr("Copy a private key into this device’s vault. The source key stays in place."),
                        (false, true) => tr("Create an Ed25519 key in this device’s vault. Signing in and unlocking includes all managed keys automatically."),
                    }
                    .into(),
                ),
                cx,
            )
            .into_any_element(),
            body.into_any_element(),
            footer.into_any_element(),
            close_button("close-key-add", busy, cx),
        ]
    }

    fn rename_dialog(&self, rename: &RenameKey, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let busy = self.keys.busy;
        let mut body = ui::dialog_body("key-rename-body")
            .child(ui::field(tr("Key name"), ui::field_size(Input::new(&rename.name)).disabled(busy)))
            .child(ui::hint(
                tr("Start with a letter or number. Use up to 64 letters, numbers, dots, dashes or underscores; names cannot end in .pub."),
                cx,
            ));
        if let Some(error) = &rename.error {
            body = body.child(task_error(error.clone(), cx));
        }
        let name = rename.name.read(cx).value().trim().to_owned();
        let footer = ui::dialog_footer(
            div()
                .child(
                    ui::button("cancel-rename-key", None, tr("Cancel"))
                        .outline()
                        .disabled(busy)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.close_key_dialog(window, cx)),
                        ),
                )
                .child(
                    ui::button(
                        "save-key-name",
                        None,
                        if busy { tr("Saving…") } else { tr("Save name") },
                    )
                    .primary()
                    .disabled(busy || !valid_name(&name) || name == rename.original)
                    .on_click(cx.listener(|this, _, window, cx| this.submit_rename(window, cx))),
                ),
            cx,
        );
        vec![
            ui::dialog_header(
                tr("Rename key"),
                Some(tr("Hosts keep using this key. Synced key names also update on your other devices.").into()),
                cx,
            )
            .into_any_element(),
            body.into_any_element(),
            footer.into_any_element(),
            close_button("close-key-rename", busy, cx),
        ]
    }

    fn delete_dialog(&self, delete: &DeleteKey, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let busy = self.keys.busy;
        let theme = cx.theme();
        let (muted, danger) = (theme.muted_foreground, theme.danger);
        let text = |content: SharedString| {
            div()
                .text_size(rems(0.875))
                .line_height(relative(1.43))
                .child(content)
        };
        let mut body = ui::dialog_body("key-delete-body").child(text(
            tr("Hosts and Groups are kept. Those using this key will need a different key before connecting.").into(),
        ));
        if !delete.hosts.is_empty() {
            body = body.child(
                div()
                    .child(text(tr("Hosts currently using this key:").into()))
                    .children(delete.hosts.iter().map(|host| text(reveal(host).into()))),
            );
        }
        let force = delete.force;
        let toggle = cx.listener(|this, _: &ClickEvent, _, cx| {
            if let Some(KeyDialog::Delete(delete)) = &mut this.keys.dialog
                && !this.keys.busy
            {
                delete.force = !delete.force;
                cx.notify();
            }
        });
        body = body
            .child(
                div()
                    .id("force-key-deletion")
                    .flex()
                    .items_start()
                    .gap(rems(0.5))
                    .cursor_pointer()
                    .on_click(toggle)
                    .child(Checkbox::new("force-key-deletion-box").checked(force).disabled(busy).mt(rems(0.15)))
                    .child(
                        text(tr("Force deletion even if hosts or Groups use this key, including other libraries.").into())
                            .flex_1()
                            .min_w_0(),
                    ),
            )
            .child(
                div()
                    .text_size(rems(0.75))
                    .line_height(relative(1.33))
                    .text_color(muted)
                    .child(tr("Imported source files, retained encrypted history and backups are kept. This does not remove the public key from your servers.")),
            );
        if let Some(error) = &delete.error {
            body = body.child(task_error(error.clone(), cx));
        }
        let destructive = ButtonCustomVariant::new(cx)
            .color(ui::mix(danger, gpui::transparent_black(), 0.2))
            .foreground(danger)
            .border(gpui::transparent_black())
            .hover(ui::mix(danger, gpui::transparent_black(), 0.3))
            .active(ui::mix(danger, gpui::transparent_black(), 0.3));
        let footer = ui::dialog_footer(
            div()
                .child(
                    ui::button("cancel-delete-key", None, tr("Cancel"))
                        .outline()
                        .disabled(busy)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.close_key_dialog(window, cx)),
                        ),
                )
                .child(
                    ui::button(
                        "confirm-delete-key",
                        None,
                        if busy {
                            tr("Deleting…")
                        } else if force {
                            tr("Force delete key")
                        } else {
                            tr("Delete key")
                        },
                    )
                    .custom(destructive)
                    .disabled(busy || (!delete.hosts.is_empty() && !force))
                    .on_click(cx.listener(|this, _, _, cx| this.submit_delete(cx))),
                ),
            cx,
        );
        vec![
            ui::dialog_header(
                tr("Delete key"),
                Some(
                    crate::i18n::message(
                        "Remove “{0}” from your library. With encrypted library sync enabled, this deletion also syncs to your approved devices.",
                        &[&reveal(&delete.name)],
                    )
                    .into(),
                ),
                cx,
            )
            .into_any_element(),
            body.into_any_element(),
            footer.into_any_element(),
            close_button("close-key-delete", busy, cx),
        ]
    }
}
