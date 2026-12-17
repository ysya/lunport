use crate::i18n::{message, tr};
use super::*;
use crate::ui;
use gpui::{ExternalPaths, FontWeight, rems};
use gpui_component::{
    ActiveTheme, Disableable, Sizable,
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

/// A small button of the web interface (`size="sm"`): an optional icon before its label.
fn small(id: impl Into<gpui::ElementId>, icon: Option<&str>, label: impl Into<SharedString>) -> Button {
    Button::new(id).small().h(rems(1.75)).px(rems(0.625)).child(
        div()
            .flex()
            .items_center()
            .gap(rems(0.25))
            .text_size(rems(0.8))
            .line_height(gpui::relative(1.))
            .font_weight(FontWeight::MEDIUM)
            .children(icon.map(|name| ui::icon(name).size(rems(0.875))))
            .child(label.into()),
    )
}

impl HostFiles {
    /// The folders from the root to the one shown, then refreshing it and uploading into it.
    fn toolbar(&self, cx: &mut Context<Self>) -> gpui::Div {
        let occupied = self.occupied();
        let location = self.folder.as_ref().map_or("/", |folder| &folder.path);
        let mut trail = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(rems(0.25))
            .min_w_0()
            .text_size(rems(0.875));
        for (index, crumb) in breadcrumbs(location).into_iter().enumerate() {
            let path = crumb.path;
            trail = trail.child(
                small(("folder-crumb", index), None, crumb.name)
                    .ghost()
                    .disabled(occupied)
                    .on_click(cx.listener(move |view, _, _, cx| view.navigate(path.clone(), cx))),
            );
        }
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(rems(0.5))
            .child(trail)
            .child(
                div()
                    .flex()
                    .gap(rems(0.5))
                    .child(
                        Button::new("refresh-files")
                            .outline()
                            .small()
                            .h(rems(1.75))
                            .px(rems(0.625))
                            .icon(ui::icon("rotate-cw").size(rems(1.)))
                            .tooltip(tr("Refresh files"))
                            .disabled(occupied)
                            .on_click(cx.listener(|view, _, _, cx| view.refresh(false, cx))),
                    )
                    .child(
                        small("upload-file", Some("arrow-up-from-line"), tr("Upload…"))
                            .primary()
                            .disabled(occupied || self.folder.is_none())
                            .on_click(cx.listener(|view, _, window, cx| view.pick_upload(window, cx))),
                    ),
            )
    }

    fn entry(&self, index: usize, entry: &RemoteEntry, last: bool, cx: &mut Context<Self>) -> gpui::Div {
        let theme = cx.theme().clone();
        let row = div()
            .flex()
            .items_center()
            .gap(rems(0.75))
            .px(rems(0.75))
            .py(rems(0.5))
            .when(!last, |row| row.border_b_1().border_color(theme.border))
            .child(
                ui::icon(if entry.kind == EntryKind::Folder { "folder" } else { "file" })
                    .size(rems(1.))
                    .flex_none()
                    .text_color(theme.muted_foreground),
            );
        let note = |text: String| {
            div()
                .flex_none()
                .text_size(rems(0.75))
                .text_color(theme.muted_foreground)
                .child(text)
        };
        let name = div()
            .flex_1()
            .min_w_0()
            .truncate()
            .text_size(rems(0.875))
            .child(entry.name.clone());
        match entry.kind {
            EntryKind::Folder => {
                let path = self
                    .folder
                    .as_ref()
                    .map(|folder| child(&folder.path, &entry.name))
                    .unwrap_or_default();
                let occupied = self.occupied();
                row.child(
                    div()
                        .id(("remote-folder", index))
                        .flex_1()
                        .min_w_0()
                        .tab_index(0)
                        .text_size(rems(0.875))
                        .when(!occupied, |name| name.cursor_pointer().hover(|name| name.underline()))
                        .child(div().truncate().child(entry.name.clone()))
                        .on_click(cx.listener(move |view, _, _, cx| view.navigate(path.clone(), cx))),
                )
            }
            EntryKind::File => {
                if let Some(limit) = self.limit_mib.filter(|limit| exceeds_limit(entry.size, *limit)) {
                    return row.child(name)
                        .child(note(message("{0} · Over {1} MiB", &[&size_label(entry.size), &limit])))
                        .child(small(("file-limit", index), None, tr("Change limit…")).outline()
                            .disabled(self.occupied())
                            .on_click(|_, _, cx| crate::settings::open_transfer_limit(cx)));
                }
                let file = entry.clone();
                row.child(name).child(note(size_label(entry.size))).child(
                    small(("download-file", index), Some("arrow-down-to-line"), tr("Download…"))
                        .outline()
                        .disabled(self.occupied())
                        .on_click(cx.listener(move |view, _, _, cx| view.download(&file, cx))),
                )
            }
            EntryKind::Link => row.child(name).child(note(tr("Link · Only regular files can be downloaded").into())),
            EntryKind::Other => row.child(name).child(note(tr("Only regular files can be downloaded").into())),
        }
    }

    fn progress(&self, active: &Active, cx: &mut Context<Self>) -> gpui::Div {
        let theme = cx.theme().clone();
        let TransferProgress { bytes, total } = active.progress;
        let verb = match active.direction {
            TransferDirection::Upload => tr("Uploading"),
            TransferDirection::Download => tr("Downloading"),
        };
        let moved = match total {
            Some(total) => format!("{} / {}", size_label(bytes), size_label(total)),
            None => size_label(bytes),
        };
        div()
            .flex()
            .flex_col()
            .p(rems(0.75))
            .border_1()
            .rounded(rems(0.5))
            .border_color(theme.border)
            .text_size(rems(0.875))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(rems(0.5))
                    .child(div().min_w_0().truncate().child(format!("{verb} {}", active.name)))
                    .child(
                        small("cancel-transfer", Some("close"), tr("Cancel"))
                            .outline()
                            .on_click(cx.listener(|view, _, _, _| view.cancel_transfer())),
                    ),
            )
            .child(
                div()
                    .mt(rems(0.25))
                    .text_size(rems(0.75))
                    .text_color(theme.muted_foreground)
                    .child(moved),
            )
            .when_some(total, |panel, total| {
                let done = bytes.min(total) as f32 / total.max(1) as f32;
                panel.child(div().mt(rems(0.5)).child(Progress::new().value(done * 100.)))
            })
            .child(
                div()
                    .mt(rems(0.5))
                    .text_size(rems(0.75))
                    .text_color(theme.muted_foreground)
                    .child(tr("Finish or cancel the transfer before closing this tab.")),
            )
    }
}

impl Render for HostFiles {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.limit_mib = self.core.file_transfer_limit_mib().ok();
        let theme = cx.theme().clone();
        let muted = |text: &'static str| {
            div()
                .p(rems(1.))
                .text_size(rems(0.875))
                .text_color(theme.muted_foreground)
                .child(text)
        };
        let primary = theme.primary;
        let mut listing = div()
            .id("remote-files")
            .min_h(rems(14.))
            .border_1()
            .rounded(rems(0.5))
            .border_color(theme.border)
            .drag_over::<ExternalPaths>(move |style, _, _, _| {
                style.border_color(primary).bg(ui::mix(primary, gpui::transparent_black(), 0.05))
            })
            .on_drop(cx.listener(|view, paths: &ExternalPaths, window, cx| {
                view.dropped(paths.paths(), window, cx)
            }));
        if self.loading {
            listing = listing.child(muted(tr("Loading remote folder…")));
        } else if let Some(folder) = &self.folder {
            if folder.entries.is_empty() {
                listing = listing.child(muted(tr("This folder is empty. Drag a file here or choose Upload.")));
            }
            for (index, entry) in folder.entries.iter().enumerate() {
                let last = index + 1 == folder.entries.len();
                listing = listing.child(self.entry(index, entry, last, cx));
            }
        }
        let limit = match self.limit_mib {
            Some(limit) => message("Single files only, up to {0} MiB. Downloads never replace an existing local file.", &[&limit]),
            None => tr("Single files only. Downloads never replace an existing local file.").into(),
        };
        let mut body = div()
            .flex()
            .flex_col()
            .gap(rems(1.))
            .px(rems(1.5))
            .pb(rems(1.25))
            .child(self.toolbar(cx));
        if let Some((_, question)) = &self.prompt {
            body = body.child(question.clone());
        }
        body = body.child(listing);
        if let Some(active) = &self.active {
            body = body.child(self.progress(active, cx));
        }
        if let Some(message) = &self.message {
            body = body.child(
                div()
                    .text_size(rems(0.875))
                    .text_color(theme.muted_foreground)
                    .child(message.clone()),
            );
        }
        if let Some(error) = &self.error {
            let mut alert = div()
                .flex()
                .flex_col()
                .items_start()
                .gap(rems(0.5))
                .text_size(rems(0.875))
                .text_color(theme.danger)
                .child(error.clone());
            if self.folder.is_none() {
                alert = alert.child(
                    small("home-folder", None, tr("Back to home folder"))
                        .outline()
                        .disabled(self.occupied())
                        .on_click(cx.listener(|view, _, _, cx| view.refresh(true, cx))),
                );
            }
            body = body.child(alert);
        }
        body = body.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(rems(0.5))
                .text_size(rems(0.75))
                .text_color(theme.muted_foreground)
                .child(limit)
                .child(
                    Button::new("transfer-limit")
                        .link()
                        .small()
                        .h(rems(1.75))
                        .px(rems(0.625))
                        .disabled(self.active.is_some())
                        .child(div().text_size(rems(0.8)).child(tr("Change transfer limit")))
                        .on_click(|_, _, cx| crate::settings::open_transfer_limit(cx)),
                ),
        );
        div()
            .id("host-files")
            .size_full()
            .overflow_y_scroll()
            .bg(theme.background)
            .child(
                div()
                    .mx_auto()
                    .w_full()
                    .max_w(rems(48.))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(rems(0.4))
                            .pt(rems(1.3))
                            .pb(rems(1.1))
                            .px(rems(1.5))
                            .child(
                                div()
                                    .text_size(rems(1.15))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(message("Files on {0}", &[&self.alias])),
                            )
                            .child(
                                div()
                                    .text_size(rems(0.8))
                                    .text_color(theme.muted_foreground)
                                    .child(
                                        tr("Browse the server, then upload a local file or download one file. Drag a file here to upload it."),
                                    ),
                            ),
                    )
                    .child(body),
            )
    }
}
