//! Inspect the active profile's OpenSSH server identities after opening the panel.
use gpui::{ClipboardItem, Context, ElementId, Entity, PromptLevel, Window, div, prelude::*};
use gpui_component::{
    Disableable,
    button::Button,
    input::{Input, InputEvent, InputState},
};
use lunport_service::desktop_core::system::{self, KnownHostEntry};

pub(super) struct KnownHosts {
    search: Entity<InputState>,
    entries: Vec<KnownHostEntry>,
    busy: bool,
    page: usize,
    error: Option<String>,
}

const PAGE_SIZE: usize = 20;

impl KnownHosts {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search =
            cx.new(|cx| InputState::new(window, cx).placeholder("Search host or fingerprint"));
        cx.subscribe(&search, |this, _, event, cx| {
            if matches!(event, InputEvent::Change) {
                this.page = 0;
                cx.notify();
            }
        })
        .detach();
        let mut panel = Self {
            search,
            entries: vec![],
            busy: false,
            page: 0,
            error: None,
        };
        panel.reload(cx);
        panel
    }

    fn reload(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        let read = cx
            .background_executor()
            .spawn(async { system::openssh_identities() });
        cx.spawn(async move |this, cx| {
            let result = read.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                match result {
                    Ok(entries) => {
                        view.entries = entries;
                        view.error = None;
                    }
                    Err(e) => {
                        view.error = Some(e);
                        view.entries.clear();
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn forget(&mut self, entry: KnownHostEntry, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let detail = format!(
            "{}\n{}\nThe original known_hosts file will be backed up.",
            entry.hosts.escape_debug(),
            entry
                .fingerprint_sha256
                .as_deref()
                .unwrap_or("Fingerprint unavailable")
        );
        let answer = window.prompt(
            PromptLevel::Warning,
            "Remove this OpenSSH server identity?",
            Some(&detail),
            &["Cancel", "Remove"],
            cx,
        );
        self.busy = true;
        cx.spawn(async move |view, cx| {
            let result = if answer.await.ok() == Some(1) {
                Some(
                    cx.background_executor()
                        .spawn(async move { system::forget_openssh_identity(entry) })
                        .await,
                )
            } else {
                None
            };
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                if let Some(outcome) = result {
                    if let Err(error) = outcome {
                        this.error = Some(error);
                    } else {
                        this.reload(cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

impl Render for KnownHosts {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let query = self.search.read(cx).value().trim().to_lowercase();
        let matches: Vec<_> = self
            .entries
            .iter()
            .filter(|row| {
                query.is_empty()
                    || [&row.hosts, &row.key_type]
                        .iter()
                        .any(|s| s.to_lowercase().contains(&query))
                    || row
                        .fingerprint_sha256
                        .as_ref()
                        .is_some_and(|s| s.to_lowercase().contains(&query))
            })
            .collect();
        self.page = self.page.min(matches.len().saturating_sub(1) / PAGE_SIZE);
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(Input::new(&self.search))
            .child(
                Button::new("reload-openssh")
                    .label("Refresh")
                    .disabled(self.busy)
                    .on_click(cx.listener(|v, _, _, cx| v.reload(cx))),
            );
        for entry in matches.iter().skip(self.page * PAGE_SIZE).take(PAGE_SIZE) {
            let item = (*entry).clone();
            let index = item.line_index as usize;
            let fingerprint = item.fingerprint_sha256.clone();
            let mut row = div().flex().flex_col().gap_1().child(format!(
                "{} · {}",
                item.hosts.escape_debug(),
                item.key_type.escape_debug()
            ));
            if let Some(marker) = &item.marker {
                row = row.child(marker.escape_debug().to_string());
            }
            if let Some(fp) = fingerprint {
                row = row.child(fp.clone()).child(
                    Button::new(ElementId::NamedInteger("copy-openssh".into(), index as u64))
                        .label("Copy fingerprint")
                        .on_click(move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(fp.clone()))
                        }),
                );
            }
            panel = panel.child(
                row.child(
                    Button::new(ElementId::NamedInteger(
                        "forget-openssh".into(),
                        index as u64,
                    ))
                    .label("Remove…")
                    .disabled(self.busy)
                    .on_click(cx.listener(move |v, _, w, cx| v.forget(item.clone(), w, cx))),
                ),
            );
        }
        let last = (self.page + 1) * PAGE_SIZE >= matches.len();
        if self.page > 0 || !last {
            panel = panel.child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("previous-identities")
                            .label("Previous")
                            .disabled(self.page == 0)
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.page = v.page.saturating_sub(1);
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("next-identities")
                            .label("Next")
                            .disabled(last)
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.page += 1;
                                cx.notify();
                            })),
                    ),
            );
        }
        panel
            .when(!self.busy && matches.is_empty(), |el| {
                el.child("No matching OpenSSH identities.")
            })
            .when_some(self.error.clone(), |el, e| el.child(e))
    }
}
