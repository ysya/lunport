use super::*;
use gpui::ExternalPaths;
use gpui_component::{
    Disableable, Sizable,
    button::{Button, ButtonVariants},
    progress::Progress,
};

pub(super) struct Crumb {
    pub(super) name: String,
    pub(super) path: String,
}

/// The folders from the root to `path`. A path without a leading slash starts at its drive.
pub(super) fn breadcrumbs(path: &str) -> Vec<Crumb> {
    let mut parts = path.split('/').filter(|part| !part.is_empty());
    let root = if path.starts_with('/') {
        "/".to_owned()
    } else {
        format!("{}/", parts.next().unwrap_or_default())
    };
    let mut crumbs = vec![Crumb {
        name: root.clone(),
        path: root.clone(),
    }];
    let mut current = root;
    for part in parts {
        if !current.ends_with('/') {
            current.push('/');
        }
        current.push_str(part);
        crumbs.push(Crumb {
            name: part.to_owned(),
            path: current.clone(),
        });
    }
    crumbs
}

pub(super) fn size_label(bytes: u64) -> String {
    const KIB: f64 = 1024.;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{:.1} MiB", bytes as f64 / (KIB * KIB))
    }
}

impl HostFiles {
    fn toolbar(&self, cx: &mut Context<Self>) -> gpui::Div {
        let occupied = self.occupied();
        let location = self.folder.as_ref().map_or("/", |folder| &folder.path);
        let mut trail = div().flex().flex_wrap().items_center().gap_1().min_w_0();
        for (index, crumb) in breadcrumbs(location).into_iter().enumerate() {
            let path = crumb.path;
            trail = trail.child(
                Button::new(("folder-crumb", index))
                    .small()
                    .label(crumb.name)
                    .disabled(occupied)
                    .on_click(cx.listener(move |view, _, _, cx| view.navigate(path.clone(), cx))),
            );
        }
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_2()
            .child(trail)
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("refresh-files")
                            .label("Refresh")
                            .disabled(occupied)
                            .on_click(cx.listener(|view, _, _, cx| view.refresh(false, cx))),
                    )
                    .child(
                        Button::new("upload-file")
                            .primary()
                            .label("Upload…")
                            .disabled(occupied || self.folder.is_none())
                            .on_click(
                                cx.listener(|view, _, window, cx| view.pick_upload(window, cx)),
                            ),
                    ),
            )
    }

    fn entry(
        &self,
        index: usize,
        entry: &RemoteEntry,
        last: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let colors = crate::settings::palette(cx);
        let row = div()
            .flex()
            .items_center()
            .gap_3()
            .px_3()
            .py_2()
            .when(!last, |row| {
                row.border_b_1().border_color(rgb(colors.border))
            });
        let note = |text: String| div().text_xs().text_color(rgb(colors.muted)).child(text);
        let name = div()
            .flex_1()
            .min_w_0()
            .truncate()
            .child(entry.name.clone());
        match entry.kind {
            EntryKind::Folder => {
                let path = self
                    .folder
                    .as_ref()
                    .map(|folder| child(&folder.path, &entry.name))
                    .unwrap_or_default();
                row.child(
                    div()
                        .id(("remote-folder", index))
                        .flex_1()
                        .min_w_0()
                        .tab_index(0)
                        .cursor_pointer()
                        .rounded_sm()
                        .hover(|d| d.bg(rgb(colors.hover)))
                        .focus(|d| d.bg(rgb(colors.selected)))
                        .child(div().truncate().child(entry.name.clone()))
                        .on_click(
                            cx.listener(move |view, _, _, cx| view.navigate(path.clone(), cx)),
                        ),
                )
                .child(note("Folder".into()))
            }
            EntryKind::File => {
                let file = entry.clone();
                row.child(name).child(note(size_label(entry.size))).child(
                    Button::new(("download-file", index))
                        .small()
                        .label("Download…")
                        .disabled(self.occupied())
                        .on_click(cx.listener(move |view, _, _, cx| view.download(&file, cx))),
                )
            }
            EntryKind::Link => row.child(name).child(note("Link".into())),
            EntryKind::Other => row.child(name).child(note("Other".into())),
        }
    }

    fn progress(&self, active: &Active, cx: &mut Context<Self>) -> gpui::Div {
        let colors = crate::settings::palette(cx);
        let TransferProgress { bytes, total } = active.progress;
        let verb = match active.direction {
            TransferDirection::Upload => "Uploading",
            TransferDirection::Download => "Downloading",
        };
        let moved = match total {
            Some(total) => format!("{} / {}", size_label(bytes), size_label(total)),
            None => size_label(bytes),
        };
        div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .border_1()
            .rounded_md()
            .border_color(rgb(colors.border))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .child(format!("{verb} {}", active.name)),
                    )
                    .child(
                        Button::new("cancel-transfer")
                            .small()
                            .label("Cancel")
                            .on_click(cx.listener(|view, _, _, _| view.cancel_transfer())),
                    ),
            )
            .child(div().text_xs().text_color(rgb(colors.muted)).child(moved))
            .when_some(total, |panel, total| {
                let done = bytes.min(total) as f32 / total.max(1) as f32;
                panel.child(Progress::new().value(done * 100.))
            })
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(colors.muted))
                    .child("Finish or cancel the transfer before closing this tab."),
            )
    }
}

impl Render for HostFiles {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = crate::settings::palette(cx);
        let muted = |text: &'static str| div().p_4().text_color(rgb(colors.muted)).child(text);
        let mut listing = div()
            .id("remote-files")
            .min_h(px(224.))
            .border_1()
            .rounded_md()
            .border_color(rgb(colors.border))
            .drag_over::<ExternalPaths>(move |style, _, _, _| style.bg(rgb(colors.selected)))
            .on_drop(cx.listener(|view, paths: &ExternalPaths, window, cx| {
                view.dropped(paths.paths(), window, cx)
            }));
        if self.loading {
            listing = listing.child(muted("Loading remote folder…"));
        } else if let Some(folder) = &self.folder {
            if folder.entries.is_empty() {
                listing = listing.child(muted(
                    "This folder is empty. Drag a file here or choose Upload.",
                ));
            }
            for (index, entry) in folder.entries.iter().enumerate() {
                let last = index + 1 == folder.entries.len();
                listing = listing.child(self.entry(index, entry, last, cx));
            }
        }
        let limit = match self.limit_mib {
            Some(limit) => format!(
                "Single files only, up to {limit} MiB. Downloads never replace an existing local file."
            ),
            None => "Single files only. Downloads never replace an existing local file.".into(),
        };
        let mut body = div()
            .flex()
            .flex_col()
            .gap_3()
            .max_w(px(780.))
            .child(div().text_lg().child(format!("Files on {}", self.alias)))
            .child(
                "Browse the server, then upload a local file or download one file. Drag a file here to upload it.",
            )
            .child(self.toolbar(cx));
        if let Some((_, question)) = &self.prompt {
            body = body.child(question.clone());
        }
        body = body.child(listing);
        if let Some(active) = &self.active {
            body = body.child(self.progress(active, cx));
        }
        if let Some(message) = &self.message {
            body = body.child(message.clone());
        }
        if let Some(error) = &self.error {
            body = body.child(div().text_color(rgb(colors.error)).child(error.clone()));
            if self.folder.is_none() {
                body = body.child(
                    div().child(
                        Button::new("home-folder")
                            .label("Back to home folder")
                            .disabled(self.occupied())
                            .on_click(cx.listener(|view, _, _, cx| view.refresh(true, cx))),
                    ),
                );
            }
        }
        body = body.child(div().text_xs().text_color(rgb(colors.muted)).child(limit));
        div()
            .id("host-files")
            .size_full()
            .overflow_y_scroll()
            .p_4()
            .child(body)
    }
}
