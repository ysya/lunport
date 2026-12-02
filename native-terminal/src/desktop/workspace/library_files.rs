//! Explicit previews and confirmations for connection settings files.
mod smoke;
pub(super) use smoke::smoke;

use super::*;
use gpui::{ElementId, PathPromptOptions};
use gpui_component::{Disableable, button::Button, checkbox::Checkbox};
use lunport_service::desktop_core::{
    DesktopCore,
    library_files::{ImportReceipt, PendingImport, ReviewedImport, SavedWorkspace},
};
use std::{collections::BTreeSet, sync::Arc};

pub(super) struct LibraryFiles {
    core: Arc<DesktopCore>,
    pub(super) focus: FocusHandle,
    pub(super) busy: bool,
    workspaces: Vec<SavedWorkspace>,
    pending: Vec<PendingImport>,
    review: Option<ReviewedImport>,
    copies: BTreeSet<String>,
    message: Option<String>,
}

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
        let view = cx.new(|cx| LibraryFiles::new(core.clone(), cx));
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
    fn new(core: Arc<DesktopCore>, cx: &mut Context<Self>) -> Self {
        let mut view = Self {
            core,
            focus: cx.focus_handle(),
            busy: false,
            workspaces: vec![],
            pending: vec![],
            review: None,
            copies: BTreeSet::new(),
            message: None,
        };
        view.refresh(cx);
        view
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
                v.workspaces = saved.unwrap_or_else(|e| {
                    v.message = Some(e);
                    vec![]
                });
                v.pending = pending.unwrap_or_else(|e| {
                    v.message = Some(e);
                    vec![]
                });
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
        self.message = None;
        let core = self.core.clone();
        let read = core.clone();
        let snapshot = cx
            .background_executor()
            .spawn(async move { read.library_export(workspace.as_deref()) });
        cx.spawn_in(window, async move |view, cx| {
            let result: Result<Option<String>, String> = async {
                let export = snapshot.await?;
                let chosen = cx
                    .update(|_, cx| {
                        cx.prompt_for_new_path(&export.directory, Some("lunport-hosts.json"))
                    })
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
                let name = target.path().display().to_string();
                if target.exists() {
                    let answer = cx
                        .update(|w, cx| {
                            w.prompt(
                                PromptLevel::Warning,
                                "Replace this export file?",
                                Some(&name.escape_debug().to_string()),
                                &["Cancel", "Replace"],
                                cx,
                            )
                        })
                        .map_err(|e| e.to_string())?;
                    if answer.await.ok() != Some(1) {
                        return Ok(None);
                    }
                }
                let message = format!(
                    "Exported {} hosts and {} groups to {}.",
                    export.hosts,
                    export.groups,
                    name.escape_debug()
                );
                cx.background_executor()
                    .spawn(async move { core.save_library_export(export, target) })
                    .await?;
                Ok(Some(message))
            }
            .await;
            let _ = view.update(cx, |v, cx| {
                v.busy = false;
                v.message = result.unwrap_or_else(Some);
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn choose_import(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let chosen = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Preview host and group settings".into()),
        });
        self.preview(
            async move {
                match chosen.await {
                    Ok(Ok(Some(mut paths))) if paths.len() == 1 => Ok(paths.pop()),
                    Ok(Ok(_)) => Ok(None),
                    _ => Err("Could not open the file picker.".into()),
                }
            },
            cx,
        );
    }

    fn preview(
        &mut self,
        chosen: impl std::future::Future<Output = Result<Option<PathBuf>, String>> + 'static,
        cx: &mut Context<Self>,
    ) {
        self.busy = true;
        self.message = None;
        let core = self.core.clone();
        cx.spawn(async move |view, cx| {
            let result = match chosen.await {
                Ok(Some(path)) => Some(
                    cx.background_executor()
                        .spawn(async move { core.preview_library_import(&path) })
                        .await,
                ),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            };
            let _ = view.update(cx, |v, cx| {
                v.busy = false;
                match result {
                    Some(Ok(review)) => {
                        v.copies.clear();
                        v.review = Some(review);
                    }
                    Some(Err(error)) => {
                        v.review = None;
                        v.copies.clear();
                        v.message = Some(error);
                    }
                    None => {}
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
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
                "Add {} hosts and {} groups to this library. Copy {} explicitly selected private keys. Source files stay in place.",
                review.preview().candidates.len(),
                review.preview().groups.len(),
                self.copies.len()
            )
        } else {
            return;
        };
        self.busy = true;
        self.message = None;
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
                        v.copies.clear();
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
                v.message = Some(match result {
                    Ok(ImportReceipt {
                        host_ids,
                        group_ids,
                        copied_key_ids,
                        ..
                    }) => format!(
                        "Imported {} hosts, {} groups and {} managed keys.",
                        host_ids.len(),
                        group_ids.len(),
                        copied_key_ids.len()
                    ),
                    Err(error) => error,
                });
                v.refresh(cx);
            });
        })
        .detach();
        cx.notify();
    }
}

fn button(
    id: impl Into<ElementId>,
    label: &'static str,
    busy: bool,
    cx: &Context<LibraryFiles>,
    click: impl Fn(&mut LibraryFiles, &mut Window, &mut Context<LibraryFiles>) + 'static,
) -> Button {
    Button::new(id)
        .label(label)
        .disabled(busy)
        .on_click(cx.listener(move |v, _, w, cx| click(v, w, cx)))
}

impl Render for LibraryFiles {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut form = div().flex().flex_col().gap_3().max_w(px(760.))
            .child(div().text_lg().child("Host and group settings"))
            .child("Export connection settings from this library or a saved workspace. Exports exclude passwords and private keys.")
            .child(button("export-current", "Export current library…", self.busy, cx, |v,w,cx| v.export(None,w,cx)))
            .child(button("import-settings", "Choose file to preview…", self.busy, cx, |v,_,cx| v.choose_import(cx)))
            .child("Choose an OpenSSH configuration, a Lunport host export or a saved sync-state.json.")
            .child(button("refresh-files", "Refresh saved workspaces and imports", self.busy, cx, |v,_,cx| v.refresh(cx)));
        if self.busy {
            form = form.child("Working…");
        }
        if let Some(message) = &self.message {
            form = form.child(message.escape_debug().to_string());
        }
        if let Some(review) = &self.review {
            let preview = review.preview();
            form = form.child(div().text_lg().child("Review import"));
            for group in &preview.groups {
                let parent = group
                    .payload
                    .parent_id
                    .as_ref()
                    .and_then(|id| preview.groups.iter().find(|g| &g.id == id));
                let location = parent
                    .map(|g| format!(" · inside {}", g.payload.name.escape_debug()))
                    .unwrap_or_default();
                form = form.child(format!(
                    "Group  {}{location}",
                    group.payload.name.escape_debug()
                ));
            }
            for h in &preview.candidates {
                let group = h
                    .payload
                    .group_id
                    .as_ref()
                    .and_then(|id| preview.groups.iter().find(|g| &g.id == id));
                let location = group
                    .map(|g| format!(" · {}", g.payload.name.escape_debug()))
                    .unwrap_or_default();
                let inherited = h
                    .payload
                    .inherit
                    .iter()
                    .map(|field| field.as_str())
                    .collect::<Vec<_>>();
                let port = if inherited.contains(&"port") {
                    "group port".to_owned()
                } else {
                    h.payload.port.to_string()
                };
                form = form.child(format!(
                    "{} · {}:{port}{location}",
                    h.payload.alias.escape_debug(),
                    h.payload.hostname.escape_debug(),
                ));
                if !inherited.is_empty() {
                    form = form.child(format!("Inherits {}", inherited.join(", ")));
                }
                if h.payload
                    .imported
                    .as_ref()
                    .is_some_and(|settings| settings.unsupported.iter().any(|s| s.requires_review))
                {
                    form = form.child("Review unsupported settings before connecting.");
                }
            }
            for warning in &preview.warnings {
                let blocked = if warning.blocks_connection {
                    " · Review before connecting"
                } else {
                    ""
                };
                form = form.child(format!(
                    "{}:{} · {} · {}{blocked}",
                    warning.location.path.display().to_string().escape_debug(),
                    warning.location.line,
                    warning.keyword.escape_debug(),
                    warning.reason.escape_debug()
                ));
            }
            for path in &preview.provenance {
                form = form.child(format!(
                    "{} · {} bytes\nSHA256 {}",
                    path.path.display().to_string().escape_debug(),
                    path.bytes,
                    path.digest
                ));
            }
            let mut seen = BTreeSet::new();
            for reference in &preview.key_references {
                if !seen.insert(&reference.key_id) {
                    continue;
                }
                let id = reference.key_id.clone();
                let label = format!(
                    "Copy private key {}{}",
                    reference
                        .resolved_path
                        .as_ref()
                        .map_or_else(|| reference.value.clone(), |p| p.display().to_string())
                        .escape_debug(),
                    reference
                        .fingerprint
                        .as_ref()
                        .map(|f| format!(" · {}", f.escape_debug()))
                        .unwrap_or_default()
                );
                form = form.child(
                    Checkbox::new(SharedString::from(format!("key-{id}")))
                        .label(label)
                        .disabled(self.busy || reference.resolved_path.is_none())
                        .checked(self.copies.contains(&id))
                        .on_click(cx.listener(move |v, checked, _, cx| {
                            if *checked {
                                v.copies.insert(id.clone());
                            } else {
                                v.copies.remove(&id);
                            }
                            cx.notify();
                        })),
                );
            }
            form = form
                .child(button(
                    "confirm-import",
                    "Confirm import…",
                    self.busy || (preview.candidates.is_empty() && preview.groups.is_empty()),
                    cx,
                    |v, w, cx| v.confirm_import(None, w, cx),
                ))
                .child(button(
                    "discard-preview",
                    "Discard preview",
                    self.busy,
                    cx,
                    |v, _, cx| {
                        v.review = None;
                        v.copies.clear();
                        cx.notify();
                    },
                ));
        }
        for item in &self.pending {
            let id = item.import_id.clone();
            form = form
                .child(format!(
                    "Pending import · {} · {} hosts · {} groups · {} keys",
                    item.phase, item.host_count, item.group_count, item.key_count
                ))
                .child(button(
                    SharedString::from(format!("resume-{id}")),
                    "Resume import…",
                    self.busy,
                    cx,
                    move |v, w, cx| v.confirm_import(Some(id.clone()), w, cx),
                ));
        }
        if !self.workspaces.is_empty() {
            form = form.child(div().text_lg().child("Saved workspaces"));
        }
        for row in &self.workspaces {
            let name = if row.active {
                "Current library"
            } else if row.id == "original" {
                "Original workspace"
            } else {
                "Saved server workspace"
            };
            let service = row.service.as_deref().unwrap_or("Local");
            form = form.child(format!(
                "{name} · {} · {} hosts · {} groups\n{}",
                service.escape_debug(),
                row.hosts,
                row.groups,
                row.id
            ));
            if let Some(error) = &row.error {
                form = form.child(error.clone());
                continue;
            }
            let id = row.id.clone();
            form = form.child(button(
                SharedString::from(format!("export-{id}")),
                "Export workspace…",
                self.busy || (row.hosts == 0 && row.groups == 0),
                cx,
                move |v, w, cx| v.export(Some(id.clone()), w, cx),
            ));
        }
        div()
            .id("library-files")
            .track_focus(&self.focus)
            .size_full()
            .overflow_y_scroll()
            .p_4()
            .child(form)
    }
}
