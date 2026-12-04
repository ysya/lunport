//! Explicit previews and confirmations for connection settings files, laid out as the web interface's Import page and its
//! dialog of saved workspaces and exports.
mod smoke;
pub(super) use smoke::smoke;

use super::sync::layout::{
    action_bar, code, disclosure, review_list, review_row, small, task_error, text, workflow_page,
    workflow_steps,
};
use super::*;
use crate::ui;
use gpui::{AnyElement, EventEmitter, FontWeight, PathPromptOptions, rems};
use gpui_component::{
    ActiveTheme, Disableable,
    button::ButtonVariants,
    checkbox::Checkbox,
    input::{Input, InputEvent, InputState},
};
use lunport_service::desktop_core::{
    DesktopCore,
    library_files::{
        ImportPreview, ImportReceipt, PendingImport, ReviewedImport, SavedWorkspace, saved_time,
    },
};
use std::{collections::BTreeSet, sync::Arc};

pub(super) struct LibraryFiles {
    core: Arc<DesktopCore>,
    pub(super) focus: FocusHandle,
    pub(super) busy: bool,
    workspaces: Vec<SavedWorkspace>,
    pending: Vec<PendingImport>,
    /// Whether the saved workspaces and pending imports have been read once, and whether their last reading failed.
    loaded: bool,
    workspaces_failed: bool,
    pending_failed: bool,
    review: Option<ReviewedImport>,
    /// The review of an import already submitted, kept on the page when that import did not finish, as the web interface keeps
    /// it with a way to preview the file again.
    consumed: Option<ImportPreview>,
    copies: BTreeSet<String>,
    /// The file to preview, as typed or chosen, and the one the review shows.
    source: Entity<InputState>,
    reviewed_source: Option<String>,
    /// What went wrong on the page, and the counts of the last import that finished.
    error: Option<String>,
    receipt: Option<(usize, usize, usize)>,
    /// Whether the dialog of saved workspaces and exports is open, and what its last export said.
    transfer: bool,
    transfer_message: Option<(String, bool)>,
    /// Whether this view is that dialog alone, shown over another page.
    dialog_only: bool,
    sources_open: bool,
    /// Whether the preview fills the saved workspaces and pending imports, which the page then does not read.
    #[cfg(debug_assertions)]
    previewing: bool,
    /// The preview's hold on the page's scrolling, which keeps it at its end where a state names that.
    #[cfg(debug_assertions)]
    end: Option<gpui::ScrollHandle>,
    /// Whether the preview shows its review as already submitted, as after an import that did not finish.
    #[cfg(debug_assertions)]
    submitted: bool,
}

/// What the dialog of saved workspaces and exports asks of the page that opened it.
pub(super) enum TransferEvent {
    /// The dialog closed.
    Closed,
    /// The person wants to import settings, on the Import page.
    Import,
}

impl EventEmitter<TransferEvent> for LibraryFiles {}

impl Workspace {
    pub(super) fn open_library_files(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab) = self
            .tabs
            .iter()
            .find(|t| matches!(t.content, Content::Files(_)))
        {
            self.select(tab.id, window, cx);
            return;
        }
        let Source::Owned { core, .. } = &self.source else {
            return;
        };
        let core = core.clone();
        let view = cx.new(|cx| LibraryFiles::new(core, window, cx));
        let id = self.next_id;
        self.next_id += 1;
        self.tabs.push(Tab {
            id,
            name: "Import / export".into(),
            content: Content::Files(view),
        });
        self.select(id, window, cx);
    }
}

impl LibraryFiles {
    /// The Import page.
    pub(super) fn new(core: Arc<DesktopCore>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let source = cx.new(|cx| {
            InputState::new(window, cx).placeholder("/path/to/ssh/config or lunport-hosts.json")
        });
        cx.subscribe(&source, |_, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        })
        .detach();
        let mut view = Self {
            core,
            focus: cx.focus_handle(),
            busy: false,
            workspaces: vec![],
            pending: vec![],
            loaded: false,
            workspaces_failed: false,
            pending_failed: false,
            review: None,
            consumed: None,
            copies: BTreeSet::new(),
            source,
            reviewed_source: None,
            error: None,
            receipt: None,
            transfer: false,
            transfer_message: None,
            dialog_only: false,
            sources_open: false,
            #[cfg(debug_assertions)]
            previewing: false,
            #[cfg(debug_assertions)]
            end: None,
            #[cfg(debug_assertions)]
            submitted: false,
        };
        view.refresh(cx);
        view
    }

    /// The dialog of saved workspaces and exports alone, for a page that shows it over itself.
    pub(super) fn dialog(core: Arc<DesktopCore>, window: &mut Window, cx: &mut App) -> Entity<Self> {
        cx.new(|cx| {
            let mut view = Self::new(core, window, cx);
            view.transfer = true;
            view.dialog_only = true;
            view
        })
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        let core = self.core.clone();
        let load = cx
            .background_executor()
            .spawn(async move { (core.saved_libraries(), core.pending_library_imports()) });
        cx.spawn(async move |view, cx| {
            let (saved, pending) = load.await;
            let _ = view.update(cx, |v, cx| {
                v.busy = false;
                v.loaded = true;
                #[cfg(debug_assertions)]
                if v.previewing {
                    cx.notify();
                    return;
                }
                // Each list says on its own that it could not be read, in the web interface's words.
                v.workspaces_failed = saved.is_err();
                v.pending_failed = pending.is_err();
                v.workspaces = saved.unwrap_or_default();
                v.pending = pending.unwrap_or_default();
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn export(&mut self, workspace: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.transfer_message = None;
        let core = self.core.clone();
        cx.spawn_in(window, async move |view, cx| {
            let result = write_export(core, workspace, cx).await;
            let _ = view.update(cx, |v, cx| {
                v.busy = false;
                v.transfer_message = match result {
                    Ok(written) => written.map(|(hosts, groups, name)| {
                        (
                            format!("Exported {hosts} hosts and {groups} Groups to {name}. Import this file into your local library. Assign SSH keys afterward."),
                            false,
                        )
                    }),
                    Err(error) => Some((error, true)),
                };
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Opens the dialog of saved workspaces and exports, reading the saved workspaces afresh as the web interface does each time
    /// it opens.
    /// A page made just now is still reading its lists: the dialog opens over that reading rather than waiting for it.
    pub(super) fn open_transfer(&mut self, cx: &mut Context<Self>) {
        if !self.transfer {
            self.transfer_message = None;
        }
        self.transfer = true;
        self.refresh(cx);
        cx.notify();
    }

    /// Asks for the file to import and puts its path in the source field.
    fn choose_import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let chosen = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Choose SSH configuration or Lunport hosts".into()),
        });
        cx.spawn_in(window, async move |view, cx| {
            let path = match chosen.await {
                Ok(Ok(Some(mut paths))) if paths.len() == 1 => paths.pop(),
                Ok(Ok(_)) => return,
                _ => {
                    let _ = view.update(cx, |v, cx| {
                        v.error = Some("Could not open the file picker.".into());
                        cx.notify();
                    });
                    return;
                }
            };
            let _ = view.update_in(cx, |v, window, cx| {
                if let Some(path) = path {
                    v.discard_review();
                    v.error = None;
                    let path = path.display().to_string();
                    v.source.update(cx, |field, cx| field.set_value(path, window, cx));
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Previews the file the source field names.
    fn preview_source(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let path = self.source.read(cx).value().trim().to_owned();
        if path.is_empty() {
            return;
        }
        self.preview(async move { Ok(Some(PathBuf::from(path))) }, cx);
    }

    fn preview(
        &mut self,
        chosen: impl std::future::Future<Output = Result<Option<PathBuf>, String>> + 'static,
        cx: &mut Context<Self>,
    ) {
        self.busy = true;
        self.error = None;
        let core = self.core.clone();
        cx.spawn(async move |view, cx| {
            let result = match chosen.await {
                Ok(Some(path)) => Some(
                    cx.background_executor()
                        .spawn(async move {
                            let shown = path.display().to_string();
                            core.preview_library_import(&path).map(|review| (review, shown))
                        })
                        .await,
                ),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            };
            let _ = view.update(cx, |v, cx| {
                v.busy = false;
                match result {
                    Some(Ok((review, shown))) => {
                        v.copies.clear();
                        v.review = Some(review);
                        v.reviewed_source = Some(shown);
                        v.receipt = None;
                        #[cfg(debug_assertions)]
                        if v.submitted {
                            v.consumed = v.review.take().map(|review| review.preview().clone());
                            v.error = Some("Import preview expired. Review this source again.".into());
                        }
                    }
                    Some(Err(error)) => {
                        v.discard_review();
                        v.error = Some(error);
                    }
                    None => {}
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn discard_review(&mut self) {
        self.review = None;
        self.consumed = None;
        self.reviewed_source = None;
        self.copies.clear();
    }

    fn confirm_import(
        &mut self,
        resume: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy {
            return;
        }
        let mut approved_review = None;
        let resumed = resume.is_some();
        let detail = if let Some(id) = &resume {
            format!(
                "Continue the saved import {} in this library.",
                id.escape_debug()
            )
        } else if let Some(review) = &self.review {
            approved_review = Some((
                review.token().to_owned(),
                self.copies.iter().cloned().collect::<Vec<_>>(),
            ));
            format!(
                "Add {} hosts and {} Groups to this library. Copy {} explicitly selected private keys. Source files stay in place.",
                review.preview().candidates.len(),
                review.preview().groups.len(),
                self.copies.len()
            )
        } else {
            return;
        };
        self.busy = true;
        self.error = None;
        let answer = window.prompt(
            PromptLevel::Warning,
            "Confirm settings import?",
            Some(&detail),
            &["Cancel", "Import"],
            cx,
        );
        let core = self.core.clone();
        cx.spawn(async move |view, cx| {
            if answer.await.ok() != Some(1) {
                let _ = view.update(cx, |v, cx| {
                    v.busy = false;
                    cx.notify();
                });
                return;
            }
            let result = if let Some(id) = resume {
                cx.background_executor()
                    .spawn(async move { core.resume_library_import(&id) })
                    .await
            } else if let Some((token, copies)) = approved_review {
                let Ok(review) = view.update(cx, |v, _| {
                    if v.review
                        .as_ref()
                        .is_some_and(|review| review.token() == token)
                    {
                        // The review stays on the page, submitted, until the import finishes.
                        v.consumed = v.review.as_ref().map(|review| review.preview().clone());
                        v.review.take()
                    } else {
                        None
                    }
                }) else {
                    return;
                };
                match review {
                    Some(review) => {
                        cx.background_executor()
                            .spawn(
                                async move { core.confirm_library_import(review, &token, &copies) },
                            )
                            .await
                    }
                    None => Err("The import preview changed. Review the file again.".into()),
                }
            } else {
                return;
            };
            let _ = view.update(cx, |v, cx| {
                v.busy = false;
                match result {
                    Ok(ImportReceipt {
                        host_ids,
                        group_ids,
                        copied_key_ids,
                        ..
                    }) => {
                        v.receipt = Some((host_ids.len(), group_ids.len(), copied_key_ids.len()));
                        // A resumed import leaves a review on the page as it is, as the web interface does.
                        if !resumed {
                            v.consumed = None;
                            v.copies.clear();
                            v.reviewed_source = None;
                        }
                    }
                    Err(error) => v.error = Some(error),
                }
                v.refresh(cx);
            });
        })
        .detach();
        cx.notify();
    }

    /// Closes the dialog of saved workspaces and exports, telling the page that opened it.
    fn close_transfer(&mut self, import: bool, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.transfer = false;
        self.transfer_message = None;
        if self.dialog_only {
            cx.emit(if import { TransferEvent::Import } else { TransferEvent::Closed });
        }
        cx.notify();
    }

    /// The import preview the page shows: the one under review, or the one already submitted.
    fn shown_preview(&self) -> Option<&ImportPreview> {
        self.review
            .as_ref()
            .map(|review| review.preview())
            .or(self.consumed.as_ref())
    }
}

impl LibraryFiles {
    /// What the import will add, as the review lists it: Groups, hosts, notes, the keys to copy and the files read.
    fn review(&self, preview: &ImportPreview, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = cx.theme();
        let (danger, muted) = (theme.danger, theme.muted_foreground);
        let group_name = |id: &String| {
            preview
                .groups
                .iter()
                .find(|g| &g.id == id)
                .map_or_else(|| id.clone(), |g| g.payload.name.escape_debug().to_string())
        };
        let mut parts = vec![];
        if !preview.groups.is_empty() {
            let rows = preview
                .groups
                .iter()
                .map(|group| {
                    review_row()
                        .child(
                            div()
                                .min_w_0()
                                .child(entry_name(group.payload.name.escape_debug().to_string()))
                                .children(group.payload.parent_id.as_ref().map(|parent| {
                                    small(format!("Parent: {}", group_name(parent)), cx)
                                })),
                        )
                        .into_any_element()
                })
                .collect();
            parts.push(
                ui::section(
                    format!("Groups to import ({})", preview.groups.len()),
                    Some("Groups, their hierarchy and connection defaults are saved to the local library.".into()),
                    None,
                    cx,
                )
                .child(review_list(rows, cx))
                .into_any_element(),
            );
        }
        let rows = preview
            .candidates
            .iter()
            .map(|host| {
                let review = host
                    .payload
                    .imported
                    .as_ref()
                    .is_some_and(|settings| settings.unsupported.iter().any(|s| s.requires_review));
                review_row()
                    .child(
                        div()
                            .min_w_0()
                            .child(entry_name(host.payload.alias.escape_debug().to_string()))
                            .child(code(
                                format!("{}:{} · Local", host.payload.hostname.escape_debug(), host.payload.port),
                                cx,
                            ))
                            .children(host.payload.group_id.as_ref().map(|group| {
                                small(format!("Group: {}", group_name(group)), cx)
                            })),
                    )
                    .when(review, |row| {
                        row.child(
                            div()
                                .text_size(rems(0.75))
                                .text_color(danger)
                                .child("Needs review before connecting"),
                        )
                    })
                    .into_any_element()
            })
            .collect();
        parts.push(
            ui::section(
                format!("Hosts to import ({})", preview.candidates.len()),
                Some("Hosts are saved to the local library. Review any connection warnings before continuing.".into()),
                None,
                cx,
            )
            .child(review_list(rows, cx))
            .into_any_element(),
        );
        if !preview.warnings.is_empty() {
            parts.push(
                ui::section("Import notes", None, None, cx)
                    .children(preview.warnings.iter().map(|warning| {
                        div()
                            .text_size(rems(0.75))
                            .text_color(if warning.blocks_connection { danger } else { muted })
                            .child(format!(
                                "{}:{} · {}: {}",
                                warning.location.path.display().to_string().escape_debug(),
                                warning.location.line,
                                warning.keyword.escape_debug(),
                                warning.reason.escape_debug()
                            ))
                    }))
                    .into_any_element(),
            );
        }
        let mut seen = BTreeSet::new();
        let keys: Vec<_> = preview
            .key_references
            .iter()
            .filter(|reference| seen.insert(&reference.key_id))
            .map(|reference| {
                let id = reference.key_id.clone();
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.25))
                    .child(
                        Checkbox::new(SharedString::from(format!("key-{id}")))
                            .label(format!("Copy {}", reference.value.escape_debug()))
                            .text_size(rems(0.875))
                            .disabled(self.busy || self.consumed.is_some() || reference.resolved_path.is_none())
                            .checked(self.copies.contains(&id))
                            .on_click(cx.listener(move |v, checked, _, cx| {
                                if *checked {
                                    v.copies.insert(id.clone());
                                } else {
                                    v.copies.remove(&id);
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        small(
                            format!(
                                "{}{}",
                                reference.resolved_path.as_ref().map_or_else(
                                    || "Unresolved key path".to_owned(),
                                    |path| path.display().to_string().escape_debug().to_string()
                                ),
                                reference
                                    .fingerprint
                                    .as_ref()
                                    .map(|f| format!(" · {}", f.escape_debug()))
                                    .unwrap_or_default()
                            ),
                            cx,
                        )
                        .ml(rems(1.5)),
                    )
            })
            .collect();
        if !keys.is_empty() {
            parts.push(
                ui::section(
                    "Optional key copies",
                    Some("Choose each private key to copy into Lunport. Source files remain in place. Hosts with missing keys can be saved and completed later.".into()),
                    None,
                    cx,
                )
                .children(keys)
                .into_any_element(),
            );
        }
        let open = self.sources_open;
        let view = cx.weak_entity();
        parts.push(
            div()
                .flex()
                .flex_col()
                .gap(rems(0.5))
                .child(disclosure(
                    "reviewed-sources",
                    format!("Reviewed source files ({})", preview.provenance.len()),
                    open,
                    0.75,
                    move |_, cx| {
                        let _ = view.update(cx, |v, cx| {
                            v.sources_open = !v.sources_open;
                            cx.notify();
                        });
                    },
                    cx,
                ))
                .when(open, |list| {
                    list.children(preview.provenance.iter().map(|source| {
                        small(
                            format!(
                                "{} · {} bytes\nSHA256 {}",
                                source.path.display().to_string().escape_debug(),
                                source.bytes,
                                source.digest
                            ),
                            cx,
                        )
                    }))
                })
                .into_any_element(),
        );
        parts
    }

    /// The imports whose saved progress still needs to finish.
    fn pending_section(&self, cx: &mut Context<Self>) -> AnyElement {
        let line = cx.theme().border;
        let mut section = ui::section(
            "Pending imports",
            Some("Continue imports whose saved progress still needs to finish.".into()),
            Some(
                ui::small_button("refresh-files", None, "Refresh pending imports")
                    .outline()
                    .disabled(self.busy)
                    .on_click(cx.listener(|v, _, _, cx| v.refresh(cx)))
                    .into_any_element(),
            ),
            cx,
        );
        if !self.loaded {
            section = section.child(text("Loading pending imports…", true, cx));
        } else if self.pending_failed {
            section = section.child(task_error("Pending imports could not be read.", cx));
        } else if self.pending.is_empty() {
            section = section.child(text("No pending imports.", true, cx));
        } else {
            section = section.child(div().flex().flex_col().children(self.pending.iter().enumerate().map(|(index, item)| {
                let id = item.import_id.clone();
                review_row()
                    .when(index > 0, |row| row.border_t_1().border_color(line))
                    .child(
                        div()
                            .min_w_0()
                            .child(code(item.import_id.clone(), cx).text_color(cx.theme().foreground))
                            .child(small(
                                format!(
                                    "{} · {} hosts · {} Groups · {} keys",
                                    item.phase.escape_debug(),
                                    item.host_count,
                                    item.group_count,
                                    item.key_count
                                ),
                                cx,
                            )),
                    )
                    .child(
                        ui::button(SharedString::from(format!("resume-{id}")), None, "Retry import")
                            .outline()
                            .disabled(self.busy)
                            .on_click(cx.listener(move |v, _, w, cx| v.confirm_import(Some(id.clone()), w, cx))),
                    )
            })));
        }
        section.into_any_element()
    }

    /// The Import page.
    fn page(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let preview = self.shown_preview().map(|preview| {
            (preview.candidates.len(), preview.groups.len())
        });
        let current = if preview.is_some() { 1 } else if self.receipt.is_some() { 2 } else { 0 };
        let mut parts = vec![
            ui::page_header(
                "Import hosts and Groups",
                None,
                Some("Review an SSH configuration, a Lunport host export, or an old Lunport sync-state.json. Saved-workspace imports restore hosts and Groups; assign new SSH keys afterward. Source files stay in place.".into()),
                None,
                cx,
            )
            .into_any_element(),
            workflow_steps(
                &["Choose source", "Review", "Finish"],
                current,
                self.receipt.is_some() && preview.is_none(),
                cx,
            )
            .into_any_element(),
        ];
        if let Some(error) = &self.error {
            parts.push(task_error(error.escape_debug().to_string(), cx).into_any_element());
        }
        if let Some((hosts, groups, keys)) = self.receipt.filter(|_| preview.is_none()) {
            parts.push(
                ui::notice(cx)
                    .gap(rems(0.5))
                    .child(div().text_size(rems(0.95)).font_weight(FontWeight::SEMIBOLD).child("Import completed"))
                    .child(format!("Import completed: {hosts} hosts, {groups} Groups, {keys} copied keys."))
                    .into_any_element(),
            );
        }
        match preview {
            None => parts.push(
                ui::section(
                    if self.receipt.is_some() { "Import another file" } else { "Source file" },
                    Some("Choose an SSH configuration or a saved sync-state.json, then review the hosts before importing.".into()),
                    None,
                    cx,
                )
                .child(ui::field(
                    "Source file",
                    ui::field_size(Input::new(&self.source))
                        .font_family(ui::mono(cx))
                        .disabled(self.busy),
                ))
                .child(action_bar(
                    None,
                    div()
                        .child(
                            ui::button("choose-import", None, "Choose file")
                                .outline()
                                .disabled(self.busy)
                                .on_click(cx.listener(|v, _, w, cx| v.choose_import(w, cx))),
                        )
                        .child(
                            ui::button("import-settings", None, if self.busy { "Working…" } else { "Preview import" })
                                .primary()
                                .disabled(self.busy || self.source.read(cx).value().trim().is_empty())
                                .on_click(cx.listener(|v, _, _, cx| v.preview_source(cx))),
                        ),
                    cx,
                ))
                .into_any_element(),
            ),
            Some((hosts, groups)) => {
                let mut review = div().flex().flex_col().gap(rems(1.5));
                if let Some(source) = &self.reviewed_source {
                    review = review.child(code(source.escape_debug().to_string(), cx));
                }
                if let Some(shown) = self.shown_preview() {
                    review = review.child(div().flex().flex_col().gap(rems(1.)).children(self.review(shown, cx)));
                }
                let copies = self.copies.len();
                let consumed = self.consumed.is_some();
                review = review.child(action_bar(
                    Some(if consumed {
                        "This preview was already submitted. Resume a pending import below, or preview the file again.".into()
                    } else {
                        format!("{copies} private key {} selected.", if copies == 1 { "copy" } else { "copies" }).into()
                    }),
                    div()
                        .child(
                            ui::button("discard-preview", None, if consumed { "Preview again" } else { "Cancel import" })
                                .outline()
                                .disabled(self.busy)
                                .on_click(cx.listener(|v, _, window, cx| {
                                    v.discard_review();
                                    v.error = None;
                                    v.source.update(cx, |input, cx| input.focus(window, cx));
                                    cx.notify();
                                })),
                        )
                        .child(
                            ui::button(
                                "confirm-import",
                                None,
                                if self.busy {
                                    "Working…".to_owned()
                                } else if groups > 0 {
                                    format!("Import {hosts} hosts and {groups} Groups")
                                } else {
                                    format!("Import {hosts} hosts")
                                },
                            )
                            .primary()
                            .disabled(self.busy || consumed || (hosts == 0 && groups == 0))
                            .on_click(cx.listener(|v, _, w, cx| v.confirm_import(None, w, cx))),
                        ),
                    cx,
                ));
                parts.push(review.into_any_element());
            }
        }
        parts.push(self.pending_section(cx));
        parts
    }

    /// The dialog of saved workspaces and exports.
    fn transfer_dialog(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.busy;
        let mut saved = div()
            .flex()
            .flex_col()
            .items_start()
            .gap(rems(0.75))
            .child(div().font_weight(FontWeight::MEDIUM).child("Saved workspaces"))
            .child(text("Choose a source, export it, then open Import settings to preview hosts and Groups before adding them to this library.", true, cx));
        if !self.loaded {
            saved = saved.child(text("Looking for saved workspaces…", false, cx));
        } else if self.workspaces_failed {
            saved = saved.child(text("Could not list saved workspaces. Existing files are retained.", false, cx));
        } else if self.workspaces.is_empty() {
            saved = saved.child(text("No saved workspaces found.", false, cx));
        }
        saved = saved.children(self.workspaces.iter().map(|row| {
            let id = row.id.clone();
            ui_box(cx)
                .child(div().text_size(rems(0.875)).font_weight(FontWeight::MEDIUM).child(if row.active {
                    "Current library"
                } else if row.id == "original" {
                    "Original workspace"
                } else {
                    "Saved server workspace"
                }))
                .child(small(row.service.as_deref().unwrap_or("Local / older sync").escape_debug().to_string(), cx))
                .child(code(row.id.clone(), cx))
                .children(row.modified_ms.map(|ms| small(format!("Saved {}", saved_time(ms)), cx)))
                .child(match &row.error {
                    Some(error) => text(error.clone(), false, cx).text_color(cx.theme().danger),
                    None => text(format!("{} hosts · {} Groups", row.hosts, row.groups), false, cx),
                })
                .child(
                    ui::small_button(SharedString::from(format!("export-{id}")), None, "Export settings…")
                        .outline()
                        .disabled(busy || row.error.is_some() || (row.hosts == 0 && row.groups == 0))
                        .on_click(cx.listener(move |v, _, w, cx| v.export(Some(id.clone()), w, cx))),
                )
        }));
        saved = saved.child(
            ui::small_button("refresh-workspaces", None, "Refresh saved workspaces")
                .ghost()
                .disabled(busy)
                .on_click(cx.listener(|v, _, _, cx| v.refresh(cx))),
        );
        let mut body = ui::dialog_body("transfer-body")
            .gap(rems(1.25))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(rems(0.5))
                    .child(
                        ui::button("export-current", None, "Export current library…")
                            .primary()
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, w, cx| v.export(None, w, cx))),
                    )
                    .child(
                        ui::button("transfer-import", None, "Import settings…")
                            .outline()
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, _, cx| v.close_transfer(true, cx))),
                    ),
            )
            .child(saved);
        if let Some((message, failed)) = &self.transfer_message {
            body = body.child(if *failed {
                task_error(message.escape_debug().to_string(), cx)
            } else {
                text(message.clone(), false, cx)
            });
        }
        let parts = vec![
            ui::dialog_header(
                "Host and Group settings",
                Some("Export connection settings from this library or a retained workspace. Private keys, passwords and account credentials are excluded. Source files stay in place.".into()),
                cx,
            )
            .into_any_element(),
            body.into_any_element(),
            div()
                .absolute()
                .top(rems(0.5))
                .right(rems(0.5))
                .child(
                    ui::icon_button("close-transfer", "close", "Close")
                        .disabled(busy)
                        .on_click(cx.listener(|v, _, _, cx| v.close_transfer(false, cx))),
                )
                .into_any_element(),
        ];
        let view = cx.weak_entity();
        ui::layer(
            "transfer-layer",
            window,
            move |_, cx| {
                let _ = view.update(cx, |v, cx| v.close_transfer(false, cx));
            },
            ui::dialog("transfer-dialog", 42., parts, cx).relative(),
        )
        .into_any_element()
    }
}

/// Writes the host and Group settings of the current library, or of the saved workspace `workspace`, to a file the person
/// chooses, asking before it replaces one. Gives back the hosts and Groups written and the file's path, or nothing when the
/// person cancelled.
async fn write_export(
    core: Arc<DesktopCore>,
    workspace: Option<String>,
    cx: &mut gpui::AsyncWindowContext,
) -> Result<Option<(usize, usize, String)>, String> {
    let read = core.clone();
    let export = cx
        .background_executor()
        .spawn(async move { read.library_export(workspace.as_deref()) })
        .await?;
    let chosen = cx
        .update(|_, cx| cx.prompt_for_new_path(&export.directory, Some("lunport-hosts.json")))
        .map_err(|e| e.to_string())?;
    let Some(path) = chosen
        .await
        .map_err(|_| "Save dialog closed unexpectedly.")?
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let check = core.clone();
    let target = cx
        .background_executor()
        .spawn(async move { check.review_export_target(&path) })
        .await?;
    let name = target.path().display().to_string().escape_debug().to_string();
    if target.exists() {
        let answer = cx
            .update(|w, cx| {
                w.prompt(
                    PromptLevel::Warning,
                    "Replace this export file?",
                    Some(&name),
                    &["Cancel", "Replace"],
                    cx,
                )
            })
            .map_err(|e| e.to_string())?;
        if answer.await.ok() != Some(1) {
            return Ok(None);
        }
    }
    let (hosts, groups) = (export.hosts, export.groups);
    cx.background_executor()
        .spawn(async move { core.save_library_export(export, target) })
        .await?;
    Ok(Some((hosts, groups, name)))
}

/// Whether the library's own export is being written, so that a second request waits for it rather than asking for another file.
static EXPORTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Exports the current library's host and Group settings straight to a file, as the web interface's Hosts menu does, and says
/// how it went. The web interface says so in a passing notification; this window has none, so a native message says it.
pub(crate) fn export_library(core: Arc<DesktopCore>, window: &mut Window, cx: &mut App) {
    use std::sync::atomic::Ordering;
    if EXPORTING.swap(true, Ordering::SeqCst) {
        return;
    }
    window
        .spawn(cx, async move |cx| {
            let result = write_export(core, None, cx).await;
            EXPORTING.store(false, Ordering::SeqCst);
            let (level, title, detail) = match result {
                Ok(None) => return,
                Ok(Some((hosts, groups, _))) => (
                    PromptLevel::Info,
                    format!("Exported {hosts} hosts and {groups} Groups"),
                    "Passwords, SSH private keys and account credentials are excluded. Import this file on your other device, then assign SSH keys.".to_owned(),
                ),
                Err(error) => (
                    PromptLevel::Critical,
                    "Could not export host settings".to_owned(),
                    error.escape_debug().to_string(),
                ),
            };
            if let Ok(answer) = cx.update(|window, cx| window.prompt(level, &title, Some(&detail), &["OK"], cx)) {
                let _ = answer.await;
            }
        })
        .detach();
}

/// The name of what a review lists.
fn entry_name(name: String) -> gpui::Div {
    div().text_size(rems(0.875)).font_weight(FontWeight::MEDIUM).child(name)
}

/// A saved workspace's box in the dialog.
fn ui_box(cx: &App) -> gpui::Div {
    super::sync::layout::boxed(0.5, cx).items_start().w_full().gap(rems(0.5))
}

#[cfg(debug_assertions)]
impl LibraryFiles {
    /// The page in the state the preview names after `import`: `-review` previews a synthetic SSH configuration (scrolled to
    /// the import's buttons as `-review-end`), `-done` has
    /// finished an import, `-pending` holds an interrupted one, `-consumed` shows a review already submitted whose import did not
    /// finish, `-unread` could not read the pending imports, `-transfer` opens the dialog of saved workspaces with two of them, and
    /// `-transfer-unread` opens it unable to list them. `import` alone is the page with nothing chosen.
    pub(super) fn preview_state(&mut self, state: &str, window: &mut Window, cx: &mut Context<Self>) {
        let workspace = |id: &str, active, service: Option<&str>, hosts, groups| SavedWorkspace {
            id: id.into(),
            active,
            service: service.map(Into::into),
            hosts,
            groups,
            // 4 December 2026, in the morning.
            modified_ms: (!active).then_some(1_796_374_800_000),
            error: None,
        };
        // The preview's library is read-only, so its own list of pending imports cannot be read: each state shows its own.
        self.previewing = true;
        let state = state.trim_start_matches("import").trim_start_matches('-');
        if let Some(state) = state.strip_suffix("-end") {
            self.end = Some(gpui::ScrollHandle::new());
            return self.preview_state(state, window, cx);
        }
        match state {
            "consumed" => {
                self.submitted = true;
                return self.preview_state("review", window, cx);
            }
            "unread" => {
                self.loaded = true;
                self.pending_failed = true;
            }
            "transfer-unread" => {
                self.loaded = true;
                self.transfer = true;
                self.workspaces_failed = true;
            }
            "review" => {
                let folder = std::env::temp_dir().join("lunport-preview-import");
                let path = folder.join("config");
                let written = std::fs::create_dir_all(&folder).and_then(|_| {
                    std::fs::write(
                        &path,
                        "Host web-1\n  HostName web-1.example.com\n  User frank\n  Port 2222\n\nHost web-2\n  HostName web-2.example.com\n  User ops\n  Match exec true\n",
                    )
                });
                if let Err(error) = written {
                    self.error = Some(error.to_string());
                    return cx.notify();
                }
                let shown = path.display().to_string();
                self.source.update(cx, |field, cx| field.set_value(shown, window, cx));
                self.preview(async move { Ok(Some(path)) }, cx);
            }
            "done" => self.receipt = Some((2, 1, 0)),
            "pending" => {
                self.pending = vec![PendingImport {
                    import_id: "f".repeat(32),
                    phase: "committing".into(),
                    host_count: 2,
                    group_count: 1,
                    key_count: 0,
                }];
            }
            "transfer" => {
                // Opened as the Hosts menu opens it, over a page that has only just started reading its lists.
                self.open_transfer(cx);
                self.loaded = true;
                self.workspaces = vec![
                    workspace("original", false, None, 21, 4),
                    workspace(&"1".repeat(32), true, Some("https://sync.example.com"), 2, 2),
                ];
            }
            _ => {}
        }
        cx.notify();
    }
}

impl Render for LibraryFiles {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let dialog = self.transfer.then(|| self.transfer_dialog(window, cx));
        if self.dialog_only {
            return div().children(dialog).into_any_element();
        }
        let page = workflow_page("library-files", self.page(cx));
        // The review arrives after the page is first drawn, so the preview asks for the end each time.
        #[cfg(debug_assertions)]
        let page = match &self.end {
            Some(end) => {
                end.scroll_to_bottom();
                page.track_scroll(end)
            }
            None => page,
        };
        page.track_focus(&self.focus)
            .children(dialog)
            .into_any_element()
    }
}
