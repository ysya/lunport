//! The Known hosts dialog: the server identities Lunport saved for its hosts, and this computer's OpenSSH known_hosts.
use crate::i18n::{message, tr};
use super::super::{Settings, frame};
use crate::ui;
use gpui::{
    AnyElement, App, ClipboardItem, Context, Div, ElementId, Entity, FontWeight, PromptLevel,
    Window, div, prelude::*, relative, rems,
};
use gpui_component::{
    ActiveTheme, Disableable,
    button::Button,
    input::{InputEvent, InputState},
    tooltip::Tooltip,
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
    copied: Option<ElementId>,
    copy_timer: Option<gpui::Task<()>>,
    /// The preview never reads or changes the computer’s known_hosts file.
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
            crate::i18n::input("Search host, fingerprint or key type…", window, cx)
        });
        let hosts_search = cx.new(|cx| {
            crate::i18n::input("Search host, fingerprint or key type…", window, cx)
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
            copied: None,
            copy_timer: None,
            synthetic,
        };
        panel.hosts_search.update(cx, |input, cx| input.focus(window, cx));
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
                            .filter(|host| view.synthetic || host.fingerprint().is_some())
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
        if self.hosts_busy || self.synthetic {
            return;
        }
        let fingerprint = host.fingerprint().map(|(_, f)| f.to_owned()).unwrap_or_default();
        let title = message("Forget {0}’s server identity?", &[&host.draft.alias.escape_debug()]);
        let detail = message("Lunport will ask you to verify the fingerprint on the next connection. {0}The saved host and its login keys are kept.\n\n{1}", &[&(if host.shared {
                tr("This change syncs to your computers. ")
            } else {
                ""
            }), &fingerprint]);
        let answer = window.prompt(
            PromptLevel::Warning,
            &title,
            Some(&detail),
            &[tr("Cancel"), tr("Forget identity")],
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
        if self.busy || self.synthetic {
            return;
        }
        let title = message("Remove {0}?", &[&(if entry.hashed {
                tr("hashed entry").to_owned()
            } else {
                entry.hosts.escape_debug().to_string()
            })]);
        let mut detail = message("This removes the host key from known_hosts (a backup is taken first). You will re-verify the server's key on the next connect.\n\n{0} · {1}", &[&entry.key_type.escape_debug(), &entry
                .fingerprint_sha256
                .as_deref()
                .unwrap_or(tr("Fingerprint unavailable"))]);
        if entry.marker.as_deref() == Some("@revoked") {
            detail.push_str(tr("\n\nThis entry marks a revoked key. Removing it also removes that revocation rule."));
        }
        let answer = window.prompt(
            PromptLevel::Warning,
            &title,
            Some(&detail),
            &[tr("Cancel"), tr("Remove")],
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

    fn copy_button(&self, id: ElementId, fingerprint: String, cx: &Context<Self>) -> Button {
        let copied = self.copied.as_ref() == Some(&id);
        ui::icon_button(
            id.clone(),
            if copied { "check" } else { "copy" },
            if copied { tr("Copied") } else { tr("Copy fingerprint") },
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string(fingerprint.clone()));
            this.copied = Some(id.clone());
            this.copy_timer = Some(cx.spawn(async move |view, cx| {
                cx.background_executor().timer(std::time::Duration::from_secs(2)).await;
                let _ = view.update(cx, |this, cx| {
                    this.copied = None;
                    cx.notify();
                });
            }));
            cx.notify();
        }))
    }

    fn lunport_tab(&mut self, cx: &mut Context<Self>) -> Div {
        let danger = cx.theme().danger;
        let query = self.hosts_search.read(cx).value().trim().to_lowercase();
        let hosts: Vec<_> = self
            .hosts
            .iter()
            .filter(|host| {
                let (algorithm, fingerprint) = self.display_key(host);
                query.is_empty()
                    || format!(
                        "{} {} {} {algorithm} {fingerprint}",
                        host.draft.alias, host.effective_address, host.effective_port
                    )
                    .to_lowercase()
                    .contains(&query)
            })
            .collect();
        let tab = div()
            .flex()
            .flex_col()
            .gap(rems(0.75))
            .child(frame::footnote(
                tr("Shared hosts sync across your computers. Local identities stay on this device."),
                cx,
            ))
            .child(
                div().flex().items_center().gap(rems(0.5))
                    .child(div().flex_1().min_w_0().child(ui::search_field(&self.hosts_search, cx)))
                    .child(
                        ui::small_button("reload-lunport", None, tr("Reload"))
                            .outline()
                            .disabled(self.hosts_busy)
                            .on_click(cx.listener(|v, _, _, cx| v.reload_hosts(cx))),
                    ),
            )
            .when_some(self.hosts_error.clone(), |tab, error| {
                tab.child(div().text_size(rems(0.875)).text_color(danger).child(error))
            });
        if hosts.is_empty() {
            return tab.child(frame::task_state(
                if self.hosts_busy {
                    tr("Reading saved server identities…")
                } else if query.is_empty() {
                    tr("No saved server identities.")
                } else {
                    tr("No matching identities.")
                },
                cx,
            ));
        }
        let rows = hosts.into_iter().map(|host| {
            let (algorithm, fingerprint) = self.display_key(host);
            let address = endpoint(&host.effective_address, host.effective_port);
            let id = |action: &str| ElementId::Name(format!("{action}-{}", host.id).into());
            let tags = div().flex().items_center().gap(rems(0.4))
                .child(key_type(algorithm, cx))
                .child(ui::badge(
                    if host.shared { tr("Synced host") } else { tr("Local host") },
                    ui::Tone::Outline,
                    cx,
                ));
            let actions = div().flex().items_center()
                .child(self.copy_button(id("copy-identity"), fingerprint.into(), cx))
                .child(
                    ui::icon_button(id("forget-identity"), "trash-2", tr("Forget identity…"))
                        .text_color(cx.theme().muted_foreground)
                        .disabled(self.hosts_busy || self.synthetic)
                        .on_click(cx.listener({
                            let host = host.clone();
                            move |v, _, w, cx| v.forget_host(host.clone(), w, cx)
                        })),
                );
            identity_row(
                id("lunport-row"),
                host.draft.alias.escape_debug().to_string(),
                Some(address),
                tags,
                Some(fingerprint),
                actions,
                cx,
            )
        });
        tab.child(frame::group(rows, cx))
    }

    fn display_key<'a>(&self, host: &'a EditableHost) -> (&'a str, &'a str) {
        if self.synthetic {
            return if host.draft.alias == "web-1" {
                ("ssh-ed25519", "SHA256:Fr4nkL4pt0pPr3v13wK3yW3b1Ed25519Example0000")
            } else {
                ("ecdsa-sha2-nistp256", "SHA256:Ex4mpleEcdsaK3yForTh3Pr3v13wOnly00000000000")
            };
        }
        host.fingerprint().unwrap_or_default()
    }

    fn openssh_tab(&mut self, cx: &mut Context<Self>) -> Div {
        let query = self.search.read(cx).value().trim().to_lowercase();
        let matches: Vec<_> = self
            .entries
            .iter()
            .filter(|row| {
                query.is_empty()
                    || format!(
                        "{} {} {} {}",
                        if row.hashed { "Hashed host" } else { &row.hosts },
                        row.marker.as_deref().unwrap_or_default(),
                        row.key_type,
                        row.fingerprint_sha256.as_deref().unwrap_or_default()
                    )
                    .to_lowercase()
                    .contains(&query)
            })
            .collect();
        self.page = self.page.min(matches.len().saturating_sub(1) / PAGE_SIZE);
        let theme = cx.theme();
        let (muted, danger) = (theme.muted_foreground, theme.danger);
        let mut tab = div()
            .flex()
            .flex_col()
            .gap(rems(0.75))
            .child(frame::footnote(
                tr("Lunport backs up ~/.ssh/known_hosts before removal. Hashed hostnames stay hidden."),
                cx,
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .child(div().flex_1().min_w_0().child(ui::search_field(&self.search, cx)))
                    .child(
                        ui::small_button("reload-openssh", None, tr("Reload"))
                            .outline()
                            .disabled(self.busy)
                            .on_click(cx.listener(|v, _, _, cx| v.reload(cx))),
                    ),
            );
        if self.busy && self.entries.is_empty() {
            return tab.child(frame::task_state(tr("Reading known_hosts…"), cx));
        }
        if let Some(error) = self.error.clone() {
            tab = tab.child(
                frame::task_state(tr("Could not read known hosts."), cx)
                    .text_color(danger)
                    .child(div().text_size(rems(0.75)).child(error))
                    .child(
                        ui::small_button("retry-openssh", None, tr("Retry"))
                            .outline()
                            .on_click(cx.listener(|v, _, _, cx| v.reload(cx))),
                    ),
            );
            if self.entries.is_empty() {
                return tab;
            }
        }
        if self.entries.is_empty() {
            return tab.child(frame::task_state(tr("No entries — known_hosts is empty or missing."), cx));
        }
        if matches.is_empty() {
            return tab.child(frame::task_state(tr("No matching entries."), cx));
        }
        let rows = matches
            .iter().copied()
            .skip(self.page * PAGE_SIZE)
            .take(PAGE_SIZE)
            .map(|entry| {
                let id = |action: &'static str| ElementId::NamedInteger(action.into(), entry.line_index.into());
                let fingerprint = entry.fingerprint_sha256.as_deref();
                let tags = div().flex().items_center().gap(rems(0.4))
                    .child(key_type(&entry.key_type, cx))
                    .when_some(entry.marker.as_ref(), |tags, marker| {
                        tags.child(ui::badge(
                            marker.escape_debug().to_string(),
                            if marker == "@revoked" { ui::Tone::Danger } else { ui::Tone::Secondary },
                            cx,
                        ))
                    });
                let actions = div().flex().items_center()
                    .children(fingerprint.map(|fp| self.copy_button(id("copy-openssh"), fp.into(), cx)))
                    .child(
                        ui::icon_button(id("forget-openssh"), "trash-2", tr("Remove entry…"))
                            .text_color(muted)
                            .disabled(self.busy || self.synthetic)
                            .on_click(cx.listener({
                                let item = entry.clone();
                                move |v, _, w, cx| v.forget(item.clone(), w, cx)
                            })),
                    );
                identity_row(
                    id("openssh-row"),
                    if entry.hashed { tr("Hashed host").into() } else { entry.hosts.escape_debug().to_string() },
                    None, tags, fingerprint, actions, cx,
                )
            });
        tab = tab.child(frame::group(rows, cx));
        let last = (self.page + 1) * PAGE_SIZE >= matches.len();
        if self.page > 0 || !last {
            tab = tab.child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .child(
                        ui::small_button("previous-identities", None, tr("Previous"))
                            .outline()
                            .disabled(self.page == 0)
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.page = v.page.saturating_sub(1);
                                cx.notify();
                            })),
                    )
                    .child(
                        ui::small_button("next-identities", None, tr("Next"))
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

fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{}]:{port}", host.escape_debug())
    } else {
        format!("{}:{port}", host.escape_debug())
    }
}

fn key_type(algorithm: &str, cx: &App) -> impl IntoElement {
    let name = algorithm.escape_debug().to_string();
    div()
        .id("key-type")
        .max_w(rems(12.))
        .truncate()
        .font_family(ui::mono(cx))
        .text_size(rems(0.75))
        .text_color(cx.theme().muted_foreground)
        .child(name.clone())
        .tooltip(move |window, cx| Tooltip::new(name.clone()).build(window, cx))
}

/// Reserve space for the actions and let the fingerprint use the full row width.
fn identity_row(
    id: ElementId,
    title: String,
    address: Option<String>,
    tags: Div,
    fingerprint: Option<&str>,
    actions: Div,
    cx: &App,
) -> AnyElement {
    let muted = cx.theme().muted_foreground;
    div()
        .id(id)
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(rems(0.3))
        .px(rems(0.9))
        .py(rems(0.65))
        .child(
            div().w_full().flex().items_center().gap(rems(0.5))
                .child(
                    div().id("identity-name").flex_1().min_w_0()
                        .truncate()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title.clone())
                        .tooltip(move |window, cx| Tooltip::new(title.clone()).build(window, cx)),
                )
                .child(tags.flex_none())
                .child(actions.flex_none()),
        )
        .children(address.map(|address| {
            div().w_full().min_w_0()
                .font_family(ui::mono(cx)).text_size(rems(0.75)).text_color(muted)
                .child(address)
        }))
        .child(
            div().w_full().font_family(ui::mono(cx)).text_size(rems(0.78))
                .child(fingerprint.unwrap_or(tr("Fingerprint unavailable")).to_owned()),
        )
        .into_any_element()
}

impl Render for KnownHosts {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.weak_entity();
        let tabs = ui::tabs(
            "known-hosts-tabs",
            &[tr("Lunport identities"), tr("OpenSSH known_hosts")],
            self.tab,
            move |index, window, cx| {
                let _ = view.update(cx, |view, cx| {
                    view.tab = index;
                    let field = if index == 0 { &view.hosts_search } else { &view.search };
                    field.update(cx, |input, cx| input.focus(window, cx));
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
            .w_full()
            .flex_none()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(rems(0.75))
            .line_height(relative(1.5))
            .child(tabs)
            .child(content.w_full())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_keep_the_port_separate_and_escape_control_characters() {
        assert_eq!(endpoint("web-1", 22), "web-1:22");
        assert_eq!(endpoint("::1", 2222), "[::1]:2222");
        assert_eq!(endpoint("web-1\n", 22), r"web-1\n:22");
    }
}
