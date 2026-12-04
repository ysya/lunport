//! The Known hosts dialog: the server identities Lunport saved for its hosts, and this computer's OpenSSH known_hosts.
use super::super::{Settings, frame};
use crate::ui;
use gpui::{
    AnyElement, App, ClipboardItem, Context, Div, ElementId, Entity, FontWeight, PromptLevel,
    Window, div, prelude::*, relative, rems,
};
use gpui_component::{
    ActiveTheme, Disableable,
    button::ButtonVariants,
    input::{Input, InputEvent, InputState},
};
use lunport_service::desktop_core::{
    EditableHost,
    system::{self, KnownHostEntry},
};

pub(super) struct KnownHosts {
    tab: usize,
    /// The saved hosts that have a server identity.
    hosts: Vec<EditableHost>,
    hosts_search: Entity<InputState>,
    hosts_busy: bool,
    hosts_error: Option<String>,
    search: Entity<InputState>,
    entries: Vec<KnownHostEntry>,
    busy: bool,
    page: usize,
    error: Option<String>,
    /// Whether the OpenSSH tab shows made-up entries instead of this computer's file.
    synthetic: bool,
}

const PAGE_SIZE: usize = 20;

/// OpenSSH entries for a preview, so that a capture shows none of this computer's servers.
fn synthetic_entries() -> Vec<KnownHostEntry> {
    let entry = |line: u32, hosts: &str, key_type: &str, fingerprint: &str, marker: Option<&str>| {
        KnownHostEntry {
            line_hash: format!("preview-{line}"),
            line_index: line,
            hosts: hosts.into(),
            key_type: key_type.into(),
            fingerprint_sha256: Some(fingerprint.into()),
            hashed: hosts.starts_with("|1|"),
            marker: marker.map(Into::into),
        }
    };
    vec![
        entry(0, "web-1", "ssh-ed25519", "SHA256:Fr4nkL4pt0pPr3v13wK3yW3b1Ed25519Example0", None),
        entry(1, "[web-1]:2222", "ecdsa-sha2-nistp256", "SHA256:Ex4mpleEcdsaK3yForTh3Pr3v13wOnly0000000", None),
        entry(2, "|1|cHJldmlldw==|ZXhhbXBsZQ==", "ssh-ed25519", "SHA256:H4sh3dH0stK3yIsSh0wnW1th0utItsN4me000", None),
        entry(3, "web-2", "ssh-rsa", "SHA256:R3v0k3dK3yF0rTh3Pr3v13wW1thAM4rk3r0000", Some("@revoked")),
    ]
}

impl KnownHosts {
    pub fn new(synthetic: bool, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Search host, fingerprint or key type…")
        });
        let hosts_search = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Search host, fingerprint or key type…")
        });
        cx.subscribe(&search, |this, _, event, cx| {
            if matches!(event, InputEvent::Change) {
                this.page = 0;
                cx.notify();
            }
        })
        .detach();
        cx.subscribe(&hosts_search, |_, _, event, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        })
        .detach();
        let mut panel = Self {
            tab: 0,
            hosts: vec![],
            hosts_search,
            hosts_busy: false,
            hosts_error: None,
            search,
            entries: vec![],
            busy: false,
            page: 0,
            error: None,
            synthetic,
        };
        panel.reload_hosts(cx);
        panel.reload(cx);
        panel
    }

    fn reload_hosts(&mut self, cx: &mut Context<Self>) {
        let Some(core) = cx.global::<Settings>().owner.clone() else {
            return;
        };
        if self.hosts_busy {
            return;
        }
        self.hosts_busy = true;
        let read = cx.background_executor().spawn(async move { core.snapshot() });
        cx.spawn(async move |this, cx| {
            let result = read.await;
            let _ = this.update(cx, |view, cx| {
                view.hosts_busy = false;
                match result {
                    Ok(snapshot) => {
                        let mut hosts: Vec<_> = snapshot
                            .hosts
                            .into_iter()
                            .filter(|host| host.fingerprint().is_some())
                            .collect();
                        hosts.sort_by(|a, b| a.draft.alias.cmp(&b.draft.alias));
                        view.hosts = hosts;
                        view.hosts_error = None;
                    }
                    Err(error) => view.hosts_error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn forget_host(&mut self, host: EditableHost, window: &mut Window, cx: &mut Context<Self>) {
        let Some(core) = cx.global::<Settings>().owner.clone() else {
            return;
        };
        if self.hosts_busy {
            return;
        }
        let fingerprint = host.fingerprint().map(|(_, f)| f.to_owned()).unwrap_or_default();
        let title = format!(
            "Forget {}’s server identity?",
            host.draft.alias.escape_debug()
        );
        let detail = format!(
            "Lunport will ask you to verify the fingerprint on the next connection. {}The saved host and its login keys are kept.\n\n{fingerprint}",
            if host.shared {
                "This change syncs to your computers. "
            } else {
                ""
            }
        );
        let answer = window.prompt(
            PromptLevel::Warning,
            &title,
            Some(&detail),
            &["Cancel", "Forget identity"],
            cx,
        );
        self.hosts_busy = true;
        cx.spawn(async move |view, cx| {
            let result = if answer.await.ok() == Some(1) {
                Some(
                    cx.background_executor()
                        .spawn(async move { core.forget_host_identity(&host) })
                        .await,
                )
            } else {
                None
            };
            let _ = view.update(cx, |this, cx| {
                this.hosts_busy = false;
                match result {
                    Some(Err(error)) => this.hosts_error = Some(error),
                    Some(Ok(())) => this.reload_hosts(cx),
                    None => {}
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn reload(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if self.synthetic {
            self.entries = synthetic_entries();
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
        let title = format!(
            "Remove {}?",
            if entry.hashed {
                "hashed entry".to_owned()
            } else {
                entry.hosts.escape_debug().to_string()
            }
        );
        let mut detail = format!(
            "This removes the host key from known_hosts (a backup is taken first). You will re-verify the server's key on the next connect.\n\n{} · {}",
            entry.key_type.escape_debug(),
            entry
                .fingerprint_sha256
                .as_deref()
                .unwrap_or("Fingerprint unavailable")
        );
        if entry.marker.as_deref() == Some("@revoked") {
            detail.push_str("\n\nThis entry marks a revoked key. Removing it also removes that revocation rule.");
        }
        let answer = window.prompt(
            PromptLevel::Warning,
            &title,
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

    fn lunport_tab(&mut self, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (muted, danger) = (theme.muted_foreground, theme.danger);
        let query = self.hosts_search.read(cx).value().trim().to_lowercase();
        let hosts: Vec<EditableHost> = self
            .hosts
            .iter()
            .filter(|host| {
                let (algorithm, fingerprint) = host.fingerprint().unwrap_or_default();
                query.is_empty()
                    || format!(
                        "{} {} {} {algorithm} {fingerprint}",
                        host.draft.alias, host.effective_address, host.effective_port
                    )
                    .to_lowercase()
                    .contains(&query)
            })
            .cloned()
            .collect();
        let mut tab = div()
            .flex()
            .flex_col()
            .gap(rems(1.))
            .child(frame::footnote(
                "Saved server fingerprints used by Lunport’s SSH client. Identities for shared hosts sync to your computers; local hosts stay on this computer.",
                cx,
            ))
            .child(field(&self.hosts_search))
            .when_some(self.hosts_error.clone(), |tab, error| {
                tab.child(div().text_size(rems(0.875)).text_color(danger).child(error))
            });
        if hosts.is_empty() {
            return tab.child(frame::task_state(
                if self.hosts_busy {
                    "Reading saved server identities…"
                } else if query.is_empty() {
                    "No saved server identities."
                } else {
                    "No matching identities."
                },
                cx,
            ));
        }
        let busy = self.hosts_busy;
        let rows: Vec<AnyElement> = hosts
            .into_iter()
            .enumerate()
            .map(|(index, host)| {
                let (algorithm, fingerprint) = host
                    .fingerprint()
                    .map(|(a, f)| (a.to_owned(), f.to_owned()))
                    .unwrap_or_default();
                let address = if host.effective_address.contains(':') {
                    format!("[{}]", host.effective_address)
                } else {
                    host.effective_address.clone()
                };
                let copied = fingerprint.clone();
                let forgotten = host.clone();
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.75))
                    .px(rems(1.))
                    .py(rems(0.75))
                    .child(
                        div()
                            .min_w_0()
                            .flex()
                            .items_start()
                            .justify_between()
                            .gap(rems(0.75))
                            .child(
                                div()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .font_weight(FontWeight::MEDIUM)
                                            .child(host.draft.alias.clone()),
                                    )
                                    .child(
                                        div()
                                            .font_family(ui::mono(cx))
                                            .text_size(rems(0.75))
                                            .text_color(muted)
                                            .child(format!("{address}:{}", host.effective_port)),
                                    ),
                            )
                            .child(ui::badge(
                                if host.shared { "Synced host" } else { "Local host" },
                                ui::Tone::Outline,
                                cx,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(rems(0.75))
                            .font_family(ui::mono(cx))
                            .text_size(rems(0.75))
                            .child(div().text_color(muted).child(algorithm))
                            .child(fingerprint),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(rems(0.5))
                            .child(
                                ui::small_button(
                                    ElementId::NamedInteger("copy-identity".into(), index as u64),
                                    Some("copy"),
                                    "Copy",
                                )
                                .ghost()
                                .on_click(move |_, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(copied.clone()))
                                }),
                            )
                            .child(
                                ui::small_button(
                                    ElementId::NamedInteger("forget-identity".into(), index as u64),
                                    Some("trash-2"),
                                    "Forget identity…",
                                )
                                .ghost()
                                .text_color(danger)
                                .disabled(busy)
                                .on_click(cx.listener(move |v, _, w, cx| {
                                    v.forget_host(forgotten.clone(), w, cx)
                                })),
                            ),
                    )
                    .into_any_element()
            })
            .collect();
        tab = tab.child(frame::group(rows, cx));
        tab
    }

    fn openssh_tab(&mut self, cx: &mut Context<Self>) -> Div {
        let query = self.search.read(cx).value().trim().to_lowercase();
        let matches: Vec<KnownHostEntry> = self
            .entries
            .iter()
            .filter(|row| {
                query.is_empty()
                    || format!(
                        "{} {} {}",
                        row.hosts,
                        row.key_type,
                        row.fingerprint_sha256.as_deref().unwrap_or_default()
                    )
                    .to_lowercase()
                    .contains(&query)
            })
            .cloned()
            .collect();
        self.page = self.page.min(matches.len().saturating_sub(1) / PAGE_SIZE);
        let theme = cx.theme();
        let (muted, danger) = (theme.muted_foreground, theme.danger);
        let mono = ui::mono(cx);
        let mut tab = div()
            .flex()
            .flex_col()
            .gap(rems(1.))
            .child(frame::footnote(
                "Entries in ~/.ssh/known_hosts on this computer. Removing an entry creates a backup first. Hashed hostnames remain hidden.",
                cx,
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .child(div().flex_1().min_w_0().child(field(&self.search)))
                    .child(
                        ui::small_button("reload-openssh", None, "Reload")
                            .outline()
                            .disabled(self.busy)
                            .on_click(cx.listener(|v, _, _, cx| v.reload(cx))),
                    ),
            );
        if self.busy && self.entries.is_empty() {
            return tab.child(frame::task_state("Reading known_hosts…", cx));
        }
        if let Some(error) = self.error.clone() {
            tab = tab.child(
                frame::task_state("Could not read known hosts.", cx)
                    .text_color(danger)
                    .child(div().text_size(rems(0.75)).child(error))
                    .child(
                        ui::small_button("retry-openssh", None, "Retry")
                            .outline()
                            .on_click(cx.listener(|v, _, _, cx| v.reload(cx))),
                    ),
            );
            if self.entries.is_empty() {
                return tab;
            }
        }
        if self.entries.is_empty() {
            return tab.child(frame::task_state("No entries — known_hosts is empty or missing.", cx));
        }
        if matches.is_empty() {
            return tab.child(frame::task_state("No matching entries.", cx));
        }
        let busy = self.busy;
        let tag = |label: String, tone: ui::Tone, mono_text: bool, cx: &App| {
            ui::badge(label, tone, cx)
                .h(rems(1.))
                .px(rems(0.375))
                .text_size(rems(0.625))
                .when(mono_text, |badge| badge.font_family(ui::mono(cx)))
        };
        let rows: Vec<AnyElement> = matches
            .iter()
            .skip(self.page * PAGE_SIZE)
            .take(PAGE_SIZE)
            .map(|entry| {
                let item = entry.clone();
                let index = item.line_index as usize;
                let fingerprint = item.fingerprint_sha256.clone();
                let group = gpui::SharedString::from(format!("known-host-{index}"));
                let revoked = item.marker.as_deref() == Some("@revoked");
                div()
                    .id(ElementId::NamedInteger("openssh-row".into(), index as u64))
                    .group(group.clone())
                    .min_h(rems(2.25))
                    .flex()
                    .items_center()
                    .gap(rems(0.75))
                    .px(rems(0.75))
                    .py(rems(0.5))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(rems(0.125))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(rems(0.5))
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .font_family(mono.clone())
                                            .text_size(rems(0.875))
                                            .when(item.hashed, |hosts| hosts.text_color(muted))
                                            .child(item.hosts.escape_debug().to_string()),
                                    )
                                    .when(item.hashed, |line| {
                                        line.child(
                                            tag("hashed".into(), ui::Tone::Outline, false, cx)
                                                .text_color(muted),
                                        )
                                    })
                                    .child(tag(
                                        item.key_type.escape_debug().to_string(),
                                        ui::Tone::Secondary,
                                        true,
                                        cx,
                                    ))
                                    .children(item.marker.as_ref().map(|marker| {
                                        tag(
                                            marker.escape_debug().to_string(),
                                            if revoked { ui::Tone::Danger } else { ui::Tone::Secondary },
                                            true,
                                            cx,
                                        )
                                    })),
                            )
                            .children(fingerprint.clone().map(|fingerprint| {
                                div()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(rems(0.75))
                                    .text_color(muted)
                                    .child(fingerprint)
                            })),
                    )
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .items_center()
                            .opacity(0.)
                            .group_hover(group, |actions| actions.opacity(1.))
                            .children(fingerprint.map(|fingerprint| {
                                ui::icon_button(
                                    ElementId::NamedInteger("copy-openssh".into(), index as u64),
                                    "copy",
                                    "Copy fingerprint",
                                )
                                .on_click(move |_, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(fingerprint.clone()))
                                })
                            }))
                            .child(
                                ui::icon_button(
                                    ElementId::NamedInteger("forget-openssh".into(), index as u64),
                                    "trash-2",
                                    "Remove entry",
                                )
                                .size(rems(1.5))
                                .text_color(muted)
                                .disabled(busy)
                                .on_click(cx.listener(move |v, _, w, cx| v.forget(item.clone(), w, cx))),
                            ),
                    )
                    .into_any_element()
            })
            .collect();
        tab = tab.child(frame::group(rows, cx));
        let last = (self.page + 1) * PAGE_SIZE >= matches.len();
        if self.page > 0 || !last {
            tab = tab.child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .child(
                        ui::small_button("previous-identities", None, "Previous")
                            .outline()
                            .disabled(self.page == 0)
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.page = v.page.saturating_sub(1);
                                cx.notify();
                            })),
                    )
                    .child(
                        ui::small_button("next-identities", None, "Next")
                            .outline()
                            .disabled(last)
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.page += 1;
                                cx.notify();
                            })),
                    ),
            );
        }
        tab
    }
}

/// A search field of the dialog, at the height of the web interface's plain inputs.
fn field(state: &Entity<InputState>) -> impl IntoElement {
    Input::new(state).h(rems(2.)).text_size(rems(0.875))
}

impl Render for KnownHosts {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.weak_entity();
        let tabs = ui::tabs(
            "known-hosts-tabs",
            &["Lunport identities", "OpenSSH known_hosts"],
            self.tab,
            move |index, _, cx| {
                let _ = view.update(cx, |view, cx| {
                    view.tab = index;
                    cx.notify();
                });
            },
            cx,
        );
        let content = if self.tab == 0 {
            self.lunport_tab(cx)
        } else {
            self.openssh_tab(cx)
        };
        div()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(rems(1.))
            .line_height(relative(1.5))
            .child(tabs)
            .child(content)
    }
}
