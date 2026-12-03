//! The Keys page of the library window, as the web interface lays it out: its header with the ways to add a key, the search over
//! the list of keys, a key's details over the page's right edge, and the dialogs that add, rename, delete and deploy a key.
use super::*;
use crate::ui;
use gpui::{AnyElement, ClickEvent, Div, ElementId, FontWeight, SharedString, px, relative, rems};
use gpui_component::{
    ActiveTheme, Disableable,
    button::{Button, ButtonVariants},
};
use lunport_service::desktop_core::{DesktopCore, EditableHost, KeySummary, LibrarySnapshot};
use std::sync::Arc;

mod deploy;
mod dialogs;

use deploy::Deploy;
use dialogs::KeyDialog;

/// The width of the details that open over the page's right edge.
const DETAILS_WIDTH: f32 = 400.;

/// What the Keys page keeps while the window is open: its search, the key whose details it shows, and the dialog in front of it.
pub(super) struct KeysState {
    search: Entity<InputState>,
    selected: Option<String>,
    dialog: Option<KeyDialog>,
    /// Whether a change of a key is being saved.
    busy: bool,
    /// The keys the preview shows in place of the library's, which has none.
    #[cfg(debug_assertions)]
    preview: Option<Vec<KeyCard>>,
}

impl KeysState {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Connections>) -> Self {
        let search = cx
            .new(|cx| InputState::new(window, cx).placeholder("Search name, fingerprint or type…"));
        cx.subscribe(&search, |_, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        })
        .detach();
        Self {
            search,
            selected: None,
            dialog: None,
            busy: false,
            #[cfg(debug_assertions)]
            preview: None,
        }
    }

    /// Whether a key is being saved, or its public half previewed or installed on a host.
    pub(super) fn working(&self) -> bool {
        self.busy || matches!(&self.dialog, Some(KeyDialog::Deploy(deploy)) if deploy.busy())
    }
}

/// The names of the hosts that sign in with the key `id`: its own key, or its Group's when it takes the Group's authentication.
pub(super) fn used_by(hosts: &[EditableHost], id: &str) -> Vec<String> {
    hosts
        .iter()
        .filter(|host| {
            let key = if host.inherits_auth {
                host.inherited
                    .as_ref()
                    .and_then(|group| group.key_id.as_deref())
            } else {
                host.key_id.as_deref()
            };
            key == Some(id)
        })
        .map(|host| host.draft.alias.clone())
        .collect()
}

/// The rule key names follow: a letter or number, then up to 63 letters, numbers, dots, dashes or underscores, not ending in `.pub`.
fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && name.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !name.to_ascii_lowercase().ends_with(".pub")
}

/// What the page says of a failed key action: the core's fixed diagnostics in the web interface's words, and `fallback` for any
/// other error, which could hold what should not be shown.
fn action_error(error: &str, fallback: &str) -> String {
    match error {
        "This key is still used by hosts or Groups. Confirm force deletion to continue."
        | "Key deletion review changed or is blocked. Refresh the workspace and try again." => error,
        "This key has no material on this device." | "The key material is unavailable on this device." => {
            "The key reference exists, but its private key is missing on this device. Complete encrypted library sync, or import the matching private key and select it for the host."
        }
        "The vault key does not match its authoritative public identity."
        | "The vault key does not match the authoritative public identity."
        | "The saved SSH private key does not match this key reference." => {
            "The saved private key does not match this key reference. Review its fingerprint and the host’s selected key before retrying."
        }
        "The vault is unavailable; its original file was retained." => {
            "The encrypted vault could not be unlocked. Allow access to your system credential store and retry. The original vault is retained."
        }
        "The vault key cannot be read." | "The saved key cannot be read." => {
            "The saved private key could not be decrypted or read. The original vault is retained."
        }
        "The saved private key differs from the encrypted account copy." => {
            "This device’s private key differs from the current encrypted account copy. Sync the account before retrying."
        }
        "The saved SSH private key could not be parsed." => {
            "The saved private key is not readable OpenSSH material. The original vault is retained."
        }
        "The saved private key's passphrase state does not match this key reference." => {
            "The saved key’s passphrase state differs from its account metadata. Review the key on the device that originally synced it."
        }
        "record account is not writable" => {
            "Account sync is blocked. Open Account to resolve the migration, update or sync error before retrying."
        }
        "the sync code could not be read" | "the sync code is unavailable on this device" => {
            "The account’s sync credentials are unavailable. Allow credential-store access and check the Account page before retrying."
        }
        "synced private material is unavailable" => {
            "This account has no synced private copy of this key. Sync it from a device that still holds the private key."
        }
        _ => fallback,
    }
    .to_owned()
}

/// A button of the web interface's usual size whose icon is drawn smaller than the usual, as the Keys page draws its icons.
fn button(
    id: impl Into<ElementId>,
    icon_name: Option<&str>,
    label: impl Into<SharedString>,
) -> Button {
    Button::new(id).h(rems(2.)).px(rems(0.625)).child(
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(rems(0.375))
            .text_size(rems(0.875))
            .line_height(relative(1.))
            .font_weight(FontWeight::MEDIUM)
            .children(icon_name.map(|name| ui::icon(name).size(rems(0.875))))
            .child(label.into()),
    )
}

/// What went wrong with a task, under a rule of the danger colour at its left.
fn task_error(text: impl Into<SharedString>, cx: &App) -> Div {
    let danger = cx.theme().danger;
    div()
        .border_l_2()
        .border_color(danger)
        .px(rems(0.8))
        .py(rems(0.6))
        .text_size(rems(0.85))
        .line_height(relative(1.5))
        .text_color(danger)
        .child(text.into())
}

impl Connections {
    /// The keys the page lists: the library's, or the preview's in a preview.
    fn key_cards<'a>(&'a self, entries: &'a Entries) -> &'a [KeyCard] {
        #[cfg(debug_assertions)]
        if let Some(preview) = &self.keys.preview {
            return preview;
        }
        &entries.keys
    }

    /// The core and the library a key action runs on, when the library can be changed.
    fn key_library(&self, cx: &App) -> Option<(Arc<DesktopCore>, &LibrarySnapshot)> {
        let Source::Owned { core, .. } = &cx.global::<Windows>().source else {
            return None;
        };
        let snapshot = self
            .entries
            .as_ref()
            .filter(|rows| rows.editable)?
            .snapshot
            .as_ref()?;
        Some((core.clone(), snapshot))
    }

    /// The saved key a row shows, as the core changes it.
    fn key_summary(&self, id: &str) -> Option<KeySummary> {
        let snapshot = self.entries.as_ref()?.snapshot.as_ref()?;
        snapshot.keys.iter().find(|key| key.id == id).cloned()
    }

    /// Opens a key's details, or the dialog that generates one, on the Keys page. Gives back an action that is not for the page.
    pub(super) fn open_key(
        &mut self,
        action: Open,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Open> {
        match action {
            Open::NewKey => {
                self.show(Page::Keys, window, cx);
                self.add_key(true, window, cx);
            }
            Open::Key(id) => {
                self.show(Page::Keys, window, cx);
                self.keys.selected = Some(id);
            }
            other => return Some(other),
        }
        cx.notify();
        None
    }

    pub(super) fn keys_page(
        &self,
        entries: &Entries,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme();
        let (muted, background, border) = (theme.muted_foreground, theme.background, theme.border);
        let cards = self.key_cards(entries);
        let search = self.keys.search.read(cx).value().to_string();
        let query = search.trim().to_lowercase();
        let shown: Vec<(usize, &KeyCard)> = cards
            .iter()
            .enumerate()
            .filter(|(_, key)| {
                format!("{} {} {}", key.name, key.fingerprint, key.kind)
                    .to_lowercase()
                    .contains(&query)
            })
            .collect();
        let locked = self.keys.busy || !entries.editable;
        let actions = div()
            .child(
                button("import-key", Some("upload"), "Import private key")
                    .outline()
                    .disabled(locked)
                    .on_click(cx.listener(|this, _, window, cx| this.add_key(false, window, cx))),
            )
            .child(
                button("generate-key", Some("plus"), "Generate key")
                    .primary()
                    .disabled(locked)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_key(Open::NewKey, window, cx);
                    })),
            );
        let header = div()
            .flex_none()
            .px(rems(ui::PAGE_INSET))
            .pt(rems(1.1))
            .pb(rems(0.85))
            .child(ui::page_header(
                "Keys",
                Some(cards.len()),
                None,
                Some(actions),
                cx,
            ));
        let toolbar = div()
            .flex_none()
            .px(rems(ui::PAGE_INSET))
            .pb(rems(1.))
            .flex()
            .items_center()
            .gap(rems(0.8))
            .child(
                div().flex_1().max_w(rems(30.)).child(
                    Input::new(&self.keys.search)
                        .h(rems(2.15))
                        .px(rems(0.8))
                        .text_size(rems(0.85))
                        .bg(background)
                        .border_color(border)
                        .prefix(ui::icon("search").text_color(muted)),
                ),
            );
        let mut body = div()
            .id("keys-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .px(rems(ui::PAGE_INSET))
            .pb(rems(2.))
            .flex()
            .flex_col();
        // The sync summary offers to set sync up only while sync is not configured.
        if let Some((text, _)) = entries
            .sync
            .as_ref()
            .filter(|(_, action)| *action != "Set up sync")
        {
            body = body.child(
                div()
                    .mb(rems(1.))
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(rems(0.25))
                    .text_size(rems(0.875))
                    .text_color(muted)
                    .child(text.clone())
                    .child(
                        ui::small_button("keys-open-sync", None, "Open sync")
                            .ghost()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.launch(Open::Sync, window, cx)
                            })),
                    ),
            );
        }
        body = body.child(self.sync_notice(cx));
        let count = shown.len();
        let mut list = div().flex().flex_col().border_t_1().border_color(border);
        for (index, key) in shown {
            list = list.child(self.key_row(index, key, cx));
        }
        body = body.child(list);
        if count == 0 {
            body = body.child(self.keys_empty(!query.is_empty(), cx));
        }
        let details = self
            .keys
            .selected
            .as_ref()
            .and_then(|id| cards.iter().find(|key| &key.id == id))
            .map(|key| self.key_details(key, entries, cx));
        let dialog = self
            .keys
            .dialog
            .as_ref()
            .map(|dialog| self.key_dialog(dialog, entries, window, cx));
        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            // Escape closes the dialog in front first, then the details.
            .on_action(cx.listener(|this, _: &DismissEditor, window, cx| {
                if this.keys.dialog.is_some() {
                    this.close_key_dialog(window, cx);
                } else if this.keys.selected.take().is_some() {
                    cx.notify();
                } else {
                    cx.propagate();
                }
            }))
            .child(header)
            .child(toolbar)
            .child(body)
            .children(details)
            .children(dialog)
    }

    /// What the page says of keeping keys on this device, and of syncing them all.
    fn sync_notice(&self, cx: &mut Context<Self>) -> Div {
        let muted = cx.theme().muted_foreground;
        let line = |text: &'static str| {
            div()
                .text_size(rems(0.875))
                .line_height(relative(1.43))
                .text_color(muted)
                .child(text)
        };
        ui::notice(cx)
            .gap(rems(0.75))
            .mb(rems(1.))
            .child(
                div()
                    .text_size(rems(0.95))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Sync all keys automatically"),
            )
            .child(line(
                "Sign in with Passkey and unlock with your sync password. Hosts, Groups, saved SSH passwords and all managed SSH private keys then sync automatically across your devices.",
            ))
            .child(line("You can keep using your keys locally without signing in."))
            .child(
                button("keys-set-up-sync", None, "Set up automatic sync")
                    .outline()
                    .disabled(self.keys.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::Sync, window, cx))),
            )
    }

    /// What the page shows when no key is listed: none saved yet, or none that matches the search.
    fn keys_empty(&self, searching: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let mut empty = div()
            .flex()
            .flex_col()
            .items_start()
            .gap(rems(0.65))
            .py(rems(2.))
            .text_size(rems(0.85))
            .text_color(theme.muted_foreground)
            .child(ui::icon("key-round").size(rems(1.25)))
            .child(
                div()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme.foreground)
                    .child(if searching { "No matching keys" } else { "No key references yet." }),
            )
            .child(if searching {
                "Try another name, fingerprint or key type."
            } else {
                "Generate a key or import one into this device. Sign in and unlock to sync all managed keys automatically."
            });
        if searching {
            empty = empty.child(
                button("keys-clear-search", None, "Clear search")
                    .outline()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.keys
                            .search
                            .update(cx, |input, cx| input.set_value("", window, cx));
                        cx.notify();
                    })),
            );
        }
        empty
    }

    fn key_row(&self, index: usize, key: &KeyCard, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let (muted, danger, hover, primary, border) = (
            theme.muted_foreground,
            theme.danger,
            theme.accent,
            theme.primary,
            theme.border,
        );
        let chosen = self.keys.selected.as_deref() == Some(key.id.as_str());
        let id = key.id.clone();
        let locked = self.keys.busy;
        div()
            .id(ElementId::NamedInteger("key".into(), index as u64))
            .relative()
            .min_h(rems(3.75))
            .px(rems(0.8))
            .py(rems(0.7))
            .flex()
            .items_center()
            .gap(rems(0.8))
            .border_b_1()
            .border_color(border)
            .when(chosen, |row| row.bg(ui::selected(cx)))
            .when(!chosen, |row| row.hover(move |row| row.bg(hover)))
            .when(!locked, |row| {
                row.cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.keys.selected = Some(id.clone());
                        cx.notify();
                    }))
            })
            // The chosen row's edge in the primary colour.
            .when(chosen, |row| {
                row.child(
                    div()
                        .absolute()
                        .top_0()
                        .bottom_0()
                        .left_0()
                        .w(px(2.))
                        .bg(primary),
                )
            })
            .child(ui::icon("key-round").flex_none().text_color(muted))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .text_size(rems(0.9))
                            .font_weight(FontWeight::MEDIUM)
                            .child(key.name.clone()),
                    )
                    .child(
                        div()
                            .text_size(rems(0.75))
                            .text_color(muted)
                            .child(format!("{} · Local key", key.kind)),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .max_w(rems(9.))
                    .text_right()
                    .text_size(rems(0.75))
                    .text_color(if key.available { muted } else { danger })
                    .child(status_label(key)),
            )
            .into_any_element()
    }

    /// The chosen key's details, over the page's right edge.
    fn key_details(&self, key: &KeyCard, entries: &Entries, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let (border, card, muted) = (theme.border, theme.group_box, theme.muted_foreground);
        let family = ui::mono(cx);
        let locked = self.keys.busy || !entries.editable;
        let frame = || {
            div()
                .mt(rems(1.25))
                .pt(rems(1.25))
                .border_t_1()
                .border_color(border)
                .text_size(rems(0.8))
        };
        let heading = |title: &'static str| {
            div()
                .mb(rems(0.8))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title)
        };
        let section = |title: &'static str| frame().child(heading(title));
        let field = |name: &'static str, value: String| {
            div()
                .flex()
                .justify_between()
                .items_baseline()
                .gap(rems(1.))
                .text_size(rems(0.78))
                .child(div().flex_none().text_color(muted).child(name))
                .child(div().max_w(relative(0.7)).text_right().child(value))
        };
        let (rename, delete, public) = (key.id.clone(), key.id.clone(), key.public_key.clone());
        let mut buttons =
            div()
                .mt(rems(1.25))
                .mb(rems(1.5))
                .flex()
                .flex_wrap()
                .gap(rems(0.5))
                .child(
                    button("key-rename", Some("pencil-line"), "Rename")
                        .outline()
                        .flex_1()
                        .disabled(locked)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.rename_key(&rename, window, cx)
                        })),
                )
                .child(
                    button("key-delete", Some("trash-2"), "Delete key")
                        .outline()
                        .flex_1()
                        .disabled(locked)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.delete_key(&delete, window, cx)
                        })),
                );
        if key.available {
            let deploy = key.id.clone();
            buttons =
                buttons.child(
                    button("key-deploy", Some("arrow-up-right"), "Deploy public key")
                        .outline()
                        .flex_1()
                        .disabled(self.keys.busy)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.deploy_key(&deploy, window, cx)
                        })),
                );
        }
        buttons = buttons.child(
            button("key-copy", Some("copy"), "Copy public key")
                .outline()
                .flex_1()
                .disabled(self.keys.busy)
                .on_click(move |_, _, cx| {
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(public.clone()))
                }),
        );
        // The ways to bring a missing private key back come before the section's heading.
        let mut availability = frame();
        if !key.available {
            availability = availability.child(
                div()
                    .mb(rems(0.75))
                    .flex()
                    .flex_wrap()
                    .gap(rems(0.5))
                    .child(
                        ui::small_button("key-check-sync", None, "Check sync")
                            .outline()
                            .disabled(self.keys.busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.launch(Open::Sync, window, cx)
                            })),
                    )
                    .child(
                        ui::small_button("key-import-matching", None, "Import matching key…")
                            .outline()
                            .disabled(locked)
                            .on_click(
                                cx.listener(|this, _, window, cx| this.add_key(false, window, cx)),
                            ),
                    ),
            );
        }
        availability = availability.child(heading("Availability and sync")).child(
            div()
                .flex()
                .flex_col()
                .gap(rems(0.9))
                .child(field("Type", key.kind.clone()))
                .child(field("Sync", "Local library".into())),
        );
        if key.available {
            availability = availability.child(
                div()
                    .mt(rems(0.75))
                    .text_color(muted)
                    .child("Private key availability is checked when connecting."),
            );
        }
        let mut used = section("Used by");
        if key.used_by.is_empty() {
            used = used.child(div().text_color(muted).child("No hosts use this key yet."));
        }
        for host in &key.used_by {
            used = used.child(div().child(host.clone()));
        }
        let body = div()
            .id("key-details-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(rems(1.25))
            .child(
                div()
                    .text_size(rems(1.066667))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(key.name.clone()),
            )
            .child(
                div()
                    .mt(rems(0.35))
                    .font_family(family.clone())
                    .text_size(rems(0.8))
                    .text_color(muted)
                    .child(format!("Local key · {}", status_label(key))),
            )
            .child(buttons)
            .child(availability)
            .child(
                section("Fingerprint").child(
                    div()
                        .font_family(family.clone())
                        .child(key.fingerprint.clone()),
                ),
            )
            .child(
                section("Public key").child(
                    div()
                        .font_family(family)
                        .text_color(muted)
                        .child(key.public_key.clone()),
                ),
            )
            .child(used);
        div()
            .id("key-details")
            .occlude()
            .absolute()
            .top_0()
            .bottom_0()
            .right_0()
            .w(px(DETAILS_WIDTH))
            .max_w_full()
            .flex()
            .flex_col()
            .border_l_1()
            .border_color(border)
            .bg(card)
            .shadow(ui::drawer_shadow())
            // A click inside the details is not a click on the rows under them.
            .on_click(|_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex_none()
                    .px(rems(1.))
                    .py(rems(0.9))
                    .flex()
                    .items_center()
                    .justify_between()
                    .border_b_1()
                    .border_color(border)
                    .text_size(rems(0.78))
                    .text_color(muted)
                    .child("Key details")
                    .child(
                        Button::new("key-details-close")
                            .ghost()
                            .size(rems(1.75))
                            .icon(ui::icon("close").size(rems(1.)))
                            .tooltip("Close details")
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.keys.selected = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(body)
            .into_any_element()
    }
}

/// The state a key's row and its details end with. The library tells whether a key's private half is here, not why it is not.
fn status_label(key: &KeyCard) -> &'static str {
    if key.available {
        "Local library"
    } else {
        "needs material"
    }
}

/// Shows the Keys page in the state a preview document names: `keys`, `keys-empty`, `key` (a key's details), `key-import`,
/// `key-rename`, `key-delete` or `key-deploy`, once the library has been read. The preview library has no keys, so the page
/// lists two made up here.
#[cfg(debug_assertions)]
pub(super) fn preview(document: &str, cx: &mut App) {
    let document = document.to_owned();
    cx.spawn(async move |cx| {
        for _ in 0..400 {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(25))
                .await;
            let shown = cx.update(|cx| {
                let Some((handle, view)) = cx.global::<Windows>().connections.clone() else {
                    return false;
                };
                let Some(view) = view
                    .upgrade()
                    .filter(|view| view.read(cx).entries.is_some())
                else {
                    return false;
                };
                let _ = handle.update(cx, |_, window, cx| {
                    show_preview(&view, &document, window, cx)
                });
                true
            });
            if shown.unwrap_or(true) {
                break;
            }
        }
    })
    .detach();
}

#[cfg(debug_assertions)]
fn show_preview(view: &Entity<Connections>, document: &str, window: &mut Window, cx: &mut App) {
    view.update(cx, |view, cx| {
        view.show(Page::Keys, window, cx);
        let cards = if document == "keys-empty" {
            Vec::new()
        } else {
            preview_cards()
        };
        let first = cards.first().map(|key| key.id.clone());
        view.keys.preview = Some(cards);
        match document {
            "key" => view.keys.selected = first,
            "key-import" => view.add_key(false, window, cx),
            "key-rename" | "key-delete" | "key-deploy" => {
                let id = first.unwrap_or_default();
                view.keys.selected = Some(id.clone());
                match document {
                    "key-rename" => view.rename_key(&id, window, cx),
                    "key-delete" => view.delete_key(&id, window, cx),
                    _ => view.deploy_key(&id, window, cx),
                }
            }
            _ => {}
        }
        cx.notify();
    });
}

/// Two keys with made-up public halves: one whose private half is here and that a host uses, and one whose private half is not.
#[cfg(debug_assertions)]
fn preview_cards() -> Vec<KeyCard> {
    vec![
        KeyCard {
            id: "00000000000000d1".into(),
            name: "work_key".into(),
            kind: "ed25519".into(),
            fingerprint: "SHA256:5ZbLqv6Rk1nF0dWm8yTcJx3uGh2sAeP9oVi4KtNwQrE".into(),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f frank@laptop".into(),
            available: true,
            used_by: vec!["web-1".into()],
        },
        KeyCard {
            id: "00000000000000d2".into(),
            name: "deploy_key".into(),
            kind: "ed25519".into(),
            fingerprint: "SHA256:Qm3TfXc8pLw1RzJk7bVn0yHs4dGa6eUo2iCt9NxPvKA".into(),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgEA ops@example.com".into(),
            available: false,
            used_by: Vec::new(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_names_follow_the_library_rule() {
        for name in ["work_key", "a", "id_ed25519", "web-1.key", &"k".repeat(64)] {
            assert!(valid_name(name), "{name}");
        }
        for name in [
            "",
            "_key",
            ".hidden",
            "work key",
            "id_ed25519.pub",
            "KEY.PUB",
            &"k".repeat(65),
            "ключ",
        ] {
            assert!(!valid_name(name), "{name}");
        }
    }

    #[test]
    fn only_fixed_diagnostics_reach_the_page() {
        let fallback = "Could not import the key.";
        assert_eq!(
            action_error("permission denied: id_ed25519", fallback),
            fallback
        );
        assert!(
            action_error("The vault key cannot be read.", fallback)
                .starts_with("The saved private key could not")
        );
    }
}
