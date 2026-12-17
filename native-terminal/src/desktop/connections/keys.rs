//! The Keys page of the library window, as the web interface lays it out: its header with the ways to add a key, the search over
//! the list of keys, a key's details over the page's right edge, and the dialogs that add, rename, delete and deploy a key.
use crate::i18n::tr;
use super::*;
use crate::ui;
use gpui::{AnyElement, ClickEvent, Div, ElementId, FontWeight, SharedString, px, relative, rems};
use gpui_component::{
    ActiveTheme, Disableable,
    button::{Button, ButtonVariants},
};
use lunport_service::desktop_core::{
    DesktopCore, EditableHost, KeyAuthority, KeyHolder, KeyState, KeySummary, LibrarySnapshot,
};
use std::sync::Arc;

mod deploy;
mod dialogs;

use crate::ai_request::reveal;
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
    preview: Option<PreviewKeys>,
}

/// What a key's row and details say beyond its public half: whose it is, the state of its private half, and where an account's
/// central server keeps that.
#[derive(Clone, Copy)]
struct KeyFacts {
    authority: KeyAuthority,
    status: KeyState,
    storage: Option<KeyHolder>,
}

impl KeyFacts {
    fn account(&self) -> bool {
        self.authority == KeyAuthority::Account
    }

    /// Whether the private half lives outside the vault, on a hardware device or in an SSH agent.
    fn held_outside(&self) -> bool {
        matches!(
            self.storage,
            Some(KeyHolder::Hardware | KeyHolder::ExternalAgent)
        )
    }
}

/// What the page says of the library as a whole: whether an account's central server manages it, and whether changes to the
/// account's shared records are paused.
#[derive(Clone, Copy, Default)]
struct KeyLibrary {
    central: bool,
    writes_blocked: bool,
}

/// The keys a preview shows, with what each one's row says, and the library they are in.
#[cfg(debug_assertions)]
pub(super) struct PreviewKeys {
    cards: Vec<KeyCard>,
    facts: Vec<KeyFacts>,
    library: KeyLibrary,
}

impl KeysState {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Connections>) -> Self {
        let search = cx
            .new(|cx| crate::i18n::input("Search name, fingerprint or type…", window, cx));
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
            tr("The key reference exists, but its private key is missing on this device. Complete encrypted library sync, or import the matching private key and select it for the host.")
        }
        "The vault key does not match its authoritative public identity."
        | "The vault key does not match the authoritative public identity."
        | "The saved SSH private key does not match this key reference." => {
            tr("The saved private key does not match this key reference. Review its fingerprint and the host’s selected key before retrying.")
        }
        "The vault is unavailable; its original file was retained." => {
            tr("The encrypted vault could not be unlocked. Allow access to your system credential store and retry. The original vault is retained.")
        }
        "The vault key cannot be read." | "The saved key cannot be read." => {
            tr("The saved private key could not be decrypted or read. The original vault is retained.")
        }
        "The saved private key differs from the encrypted account copy." => {
            tr("This device’s private key differs from the current encrypted account copy. Sync the account before retrying.")
        }
        "The saved SSH private key could not be parsed." => {
            tr("The saved private key is not readable OpenSSH material. The original vault is retained.")
        }
        "The saved private key's passphrase state does not match this key reference." => {
            tr("The saved key’s passphrase state differs from its account metadata. Review the key on the device that originally synced it.")
        }
        "record account is not writable" => {
            tr("Account sync is blocked. Open Account to resolve the migration, update or sync error before retrying.")
        }
        "the sync code could not be read" | "the sync code is unavailable on this device" => {
            tr("The account’s sync credentials are unavailable. Allow credential-store access and check the Account page before retrying.")
        }
        "synced private material is unavailable" => {
            tr("This account has no synced private copy of this key. Sync it from a device that still holds the private key.")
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
    pub(super) fn key_cards<'a>(&'a self, entries: &'a Entries) -> &'a [KeyCard] {
        #[cfg(debug_assertions)]
        if let Some(preview) = &self.keys.preview {
            return &preview.cards;
        }
        &entries.keys
    }

    /// What the row and details of the key `card` say beyond its public half: the library's word on it, or the preview's.
    fn key_facts(&self, card: &KeyCard) -> KeyFacts {
        #[cfg(debug_assertions)]
        if let Some(preview) = &self.keys.preview
            && let Some(index) = preview.cards.iter().position(|key| key.id == card.id)
        {
            return preview.facts[index];
        }
        match self.key_summary(&card.id) {
            Some(key) => KeyFacts {
                authority: key.authority,
                status: key.status,
                storage: key.storage,
            },
            None => KeyFacts {
                authority: KeyAuthority::Local,
                status: if card.available {
                    KeyState::Available
                } else {
                    KeyState::NeedsMaterial
                },
                storage: None,
            },
        }
    }

    /// Whether an account's central server manages the library, and whether its shared writes are paused.
    fn key_library_mode(&self) -> KeyLibrary {
        #[cfg(debug_assertions)]
        if let Some(preview) = &self.keys.preview {
            return preview.library;
        }
        self.entries
            .as_ref()
            .and_then(|entries| entries.snapshot.as_ref())
            .map(|snapshot| KeyLibrary {
                central: snapshot.central,
                writes_blocked: snapshot.shared_writes_blocked,
            })
            .unwrap_or_default()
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
                button("import-key", Some("upload"), tr("Import private key"))
                    .outline()
                    .disabled(locked)
                    .on_click(cx.listener(|this, _, window, cx| this.add_key(false, window, cx))),
            )
            .child(
                button("generate-key", Some("plus"), tr("Generate key"))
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
                tr("Keys"),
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
                        ui::small_button("keys-open-sync", None, tr("Open sync"))
                            .ghost()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.launch(Open::Sync, window, cx)
                            })),
                    ),
            );
        }
        // An account managed by a central server syncs every key already.
        if !self.key_library_mode().central {
            body = body.child(self.sync_notice(cx));
        }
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
        div().mb(rems(0.8)).flex().flex_wrap().items_center().justify_between().gap(rems(0.5))
            .child(div().text_size(rems(0.8)).text_color(muted)
                .child(tr("Keys stay local unless you enable encrypted sync for all managed keys.")))
            .child(
                ui::small_button("keys-set-up-sync", None, tr("Set up sync"))
                    .outline()
                    .disabled(self.keys.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::Sync, window, cx))),
            )
    }

    /// What the page shows when no key is listed: none saved yet, or none that matches the search.
    fn keys_empty(&self, searching: bool, cx: &mut Context<Self>) -> Div {
        let central = self.key_library_mode().central;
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
                    .child(if searching { tr("No matching keys") } else { tr("No key references yet.") }),
            )
            .child(if searching {
                tr("Try another name, fingerprint or key type.")
            } else if central {
                tr("Generate or import a key to sync it automatically with your approved devices.")
            } else {
                tr("Generate a key or import one into this device. Sign in and unlock to sync all managed keys automatically.")
            });
        if searching {
            empty = empty.child(
                button("keys-clear-search", None, tr("Clear search"))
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
        let facts = self.key_facts(key);
        let central = self.key_library_mode().central;
        // A conflict always asks for attention; a missing private key does so only in a library of this device.
        let attention = facts.status == KeyState::Conflict
            || (!central && facts.status != KeyState::Available);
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
                            .child(reveal(&key.name)),
                    )
                    .child(
                        div()
                            .text_size(rems(0.75))
                            .text_color(muted)
                            .child(format!("{} · {}", reveal(&key.kind), whose(facts))),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .max_w(rems(9.))
                    .text_right()
                    .text_size(rems(0.75))
                    .text_color(if attention { danger } else { muted })
                    .child(status_label(facts, central)),
            )
            .when(facts.status == KeyState::NeedsMaterial && !facts.held_outside(), |row| {
                let id = key.id.clone();
                row.child(
                    ui::small_button(("repair-key", index), None, tr("Repair key…"))
                        .outline().disabled(locked)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.keys.selected = Some(id.clone());
                            cx.notify();
                        })),
                )
            })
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
        let facts = self.key_facts(key);
        let KeyLibrary {
            central,
            writes_blocked,
        } = self.key_library_mode();
        // An account key cannot be renamed or deleted while the account's shared writes are paused.
        let changes_locked = locked || (facts.account() && writes_blocked);
        let (rename, delete, public) = (key.id.clone(), key.id.clone(), key.public_key.clone());
        let mut buttons = div()
            .mt(rems(1.25))
            .mb(rems(1.5))
            .flex()
            .flex_wrap()
            .gap(rems(0.5));
        // A key whose identity conflicts with the account's is reviewed before anything changes it.
        if matches!(facts.status, KeyState::Available | KeyState::NeedsMaterial) {
            buttons = buttons
                .child(
                    button("key-rename", Some("pencil-line"), tr("Rename"))
                        .outline()
                        .flex_1()
                        .disabled(changes_locked)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.rename_key(&rename, window, cx)
                        })),
                )
                .child(
                    button("key-delete", Some("trash-2"), tr("Delete key"))
                        .outline()
                        .flex_1()
                        .disabled(changes_locked)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.delete_key(&delete, window, cx)
                        })),
                );
        }
        if facts.status == KeyState::Available {
            let deploy = key.id.clone();
            buttons =
                buttons.child(
                    button("key-deploy", Some("arrow-up-right"), tr("Deploy public key"))
                        .outline()
                        .flex_1()
                        .disabled(self.keys.busy)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.deploy_key(&deploy, window, cx)
                        })),
                );
        }
        buttons = buttons.child(
            button("key-copy", Some("copy"), tr("Copy public key"))
                .outline()
                .flex_1()
                .disabled(self.keys.busy)
                .on_click(move |_, _, cx| {
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(public.clone()))
                }),
        );
        let conflict = (facts.status == KeyState::Conflict).then(|| {
            task_error(
                if central {
                    tr("Review this key’s identity conflict before connecting.")
                } else {
                    tr("Local and account key metadata conflict. Review the key identity before connecting or migrating this library.")
                },
                cx,
            )
        });
        let missing = (facts.status == KeyState::NeedsMaterial).then(|| {
            div()
                .text_size(rems(0.875))
                .line_height(relative(1.43))
                .text_color(muted)
                .child(match facts.storage {
                    Some(KeyHolder::Hardware) => {
                        tr("Connect this key’s hardware device to use it on this computer.")
                    }
                    Some(KeyHolder::ExternalAgent) => {
                        tr("Connect the SSH agent that holds this key to use it on this computer.")
                    }
                    _ => {
                        tr("The matching private key is not available on this device. Check sync, or import the matching key and select it in the host’s authentication settings.")
                    }
                })
        });
        // The ways to bring a missing private key back come before the section's heading. A key on a hardware device or in an
        // SSH agent comes back with that device or agent instead.
        let mut availability = frame();
        if facts.status == KeyState::NeedsMaterial && !facts.held_outside() {
            availability = availability.child(
                div()
                    .mb(rems(0.75))
                    .flex()
                    .flex_wrap()
                    .gap(rems(0.5))
                    .child(
                        ui::small_button("key-check-sync", None, tr("Check sync"))
                            .outline()
                            .disabled(self.keys.busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.launch(Open::Sync, window, cx)
                            })),
                    )
                    .child(
                        ui::small_button("key-import-matching", None, tr("Import matching key…"))
                            .outline()
                            .disabled(locked)
                            .on_click(
                                cx.listener(|this, _, window, cx| this.add_key(false, window, cx)),
                            ),
                    ),
            );
        }
        let sync = if !central {
            tr("Local library")
        } else if facts.held_outside() {
            tr("Key reference syncs automatically")
        } else {
            tr("Automatic encrypted sync")
        };
        availability = availability.child(heading(tr("Availability and sync"))).child(
            div()
                .flex()
                .flex_col()
                .gap(rems(0.9))
                .child(field(tr("Type"), reveal(&key.kind)))
                .child(field(tr("Sync"), sync.into())),
        );
        if facts.status == KeyState::Available {
            availability = availability.child(
                div()
                    .mt(rems(0.75))
                    .text_color(muted)
                    .child(tr("Private key availability is checked when connecting.")),
            );
        }
        if central {
            availability = availability.child(
                div()
                    .mt(rems(0.75))
                    .text_color(muted)
                    .child(tr("All managed keys sync automatically to approved devices.")),
            );
        }
        let mut used = section(tr("Used by"));
        if key.used_by.is_empty() {
            used = used.child(div().text_color(muted).child(tr("No hosts use this key yet.")));
        }
        for host in &key.used_by {
            used = used.child(div().child(reveal(host)));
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
                    .child(reveal(&key.name)),
            )
            .child(
                div()
                    .mt(rems(0.35))
                    .font_family(family.clone())
                    .text_size(rems(0.8))
                    .text_color(muted)
                    .child(format!("{} · {}", whose(facts), status_label(facts, central))),
            )
            .children(conflict)
            .children(missing)
            .child(availability)
            .child(buttons)
            .child(
                section(tr("Fingerprint")).child(
                    div()
                        .font_family(family.clone())
                        .child(key.fingerprint.clone()),
                ),
            )
            .child(
                section(tr("Public key")).child(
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
                    .child(if facts.status == KeyState::NeedsMaterial && !facts.held_outside() { tr("Repair SSH key") } else { tr("Key details") })
                    .child(
                        Button::new("key-details-close")
                            .ghost()
                            .size(rems(1.75))
                            .icon(ui::icon("close").size(rems(1.)))
                            .tooltip(tr("Close details"))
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

/// Whose a key is, as its row and details say it.
fn whose(facts: KeyFacts) -> &'static str {
    if facts.account() { tr("Account key") } else { tr("Local key") }
}

/// The state a key's row and its details end with, in the web interface's words: ready, or what keeps it from being used. An
/// account's central server says why a private key is missing; a library of this device only that it is.
fn status_label(facts: KeyFacts, central: bool) -> &'static str {
    match facts.status {
        KeyState::Available if central => tr("Ready"),
        KeyState::Available => tr("Local library"),
        KeyState::NeedsMaterial => match facts.storage {
            Some(KeyHolder::Hardware) => tr("Hardware key required"),
            Some(KeyHolder::ExternalAgent) => tr("SSH agent required"),
            _ => tr("Missing private key"),
        },
        KeyState::Conflict => tr("Conflict"),
    }
}

/// Shows the Keys page in the state a preview document names, once the library has been read: `keys`, `keys-empty`, `key` (a
/// key's details), `key-import`, `key-import-paste`, `key-rename`, `key-delete` or `key-deploy` in a library of this device;
/// `key-conflict` (an account key that conflicts with this device's copy); and, in a library an account's central server manages,
/// `keys-central`, `key-central-missing` (a private key that is not on this device), `key-hardware` (one on a hardware device) and
/// `key-blocked` (an account key while shared writes are paused). The preview library has no keys, so the page lists keys made up
/// here.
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
        let central = matches!(
            document,
            "keys-central" | "key-central-missing" | "key-hardware" | "key-blocked"
        );
        let keys = match document {
            "keys-empty" => PreviewKeys {
                cards: Vec::new(),
                facts: Vec::new(),
                library: KeyLibrary::default(),
            },
            _ if central => preview_central_keys(document == "key-blocked"),
            "key-conflict" => preview_conflict_keys(),
            _ => preview_keys(),
        };
        let id = |index: usize| keys.cards.get(index).map(|key| key.id.clone());
        let selected = match document {
            "key" | "key-rename" | "key-delete" | "key-deploy" | "key-blocked" => id(0),
            "key-central-missing" | "key-conflict" => id(1),
            "key-hardware" => id(2),
            _ => None,
        };
        view.keys.preview = Some(keys);
        view.keys.selected = selected.clone();
        let id = selected.unwrap_or_default();
        match document {
            "key-import" => view.add_key(false, window, cx),
            "key-import-paste" | "key-import-paste-long" | "key-import-paste-busy" => {
                view.add_key(false, window, cx);
                view.preview_pasted_key(document == "key-import-paste-long", window, cx);
                view.keys.busy = document == "key-import-paste-busy";
            }
            "key-rename" => view.rename_key(&id, window, cx),
            "key-delete" => view.delete_key(&id, window, cx),
            "key-deploy" => view.deploy_key(&id, window, cx),
            _ => {}
        }
        cx.notify();
    });
}

/// A key with a made-up public half.
#[cfg(debug_assertions)]
fn preview_card(
    id: &str,
    name: &str,
    body: &str,
    comment: &str,
    available: bool,
    used_by: &[&str],
) -> KeyCard {
    KeyCard {
        id: id.into(),
        name: name.into(),
        kind: "ed25519".into(),
        fingerprint: format!("SHA256:{}", body.chars().rev().collect::<String>()),
        public_key: format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{body} {comment}"),
        available,
        used_by: used_by.iter().map(|host| (*host).to_owned()).collect(),
    }
}

#[cfg(debug_assertions)]
const fn preview_facts(
    authority: KeyAuthority,
    status: KeyState,
    storage: Option<KeyHolder>,
) -> KeyFacts {
    KeyFacts {
        authority,
        status,
        storage,
    }
}

/// Two keys of this device: one whose private half is here and that a host uses, and one whose private half is not.
#[cfg(debug_assertions)]
fn preview_keys() -> PreviewKeys {
    PreviewKeys {
        cards: vec![
            preview_card(
                "00000000000000d1",
                "work_key",
                "AABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
                "frank@laptop",
                true,
                &["web-1"],
            ),
            preview_card(
                "00000000000000d2",
                "deploy_key",
                "B8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgEA",
                "ops@example.com",
                false,
                &[],
            ),
        ],
        facts: vec![
            preview_facts(KeyAuthority::Local, KeyState::Available, None),
            preview_facts(KeyAuthority::Local, KeyState::NeedsMaterial, None),
        ],
        library: KeyLibrary::default(),
    }
}

/// A key of this device, and an account key whose public identity differs from the copy this device holds.
#[cfg(debug_assertions)]
fn preview_conflict_keys() -> PreviewKeys {
    let mut keys = preview_keys();
    keys.facts[1] = preview_facts(KeyAuthority::Account, KeyState::Conflict, None);
    keys
}

/// The keys of an account a central server manages: one ready, one whose private half is not on this device, one on a hardware
/// device, one in an SSH agent, and one whose identity conflicts with the account's.
#[cfg(debug_assertions)]
fn preview_central_keys(writes_blocked: bool) -> PreviewKeys {
    let card = |id: &str, name: &str, body: &str, available: bool, used_by: &[&str]| {
        preview_card(id, name, body, "frank@example.com", available, used_by)
    };
    PreviewKeys {
        cards: vec![
            card(
                "00000000000000d1",
                "work_key",
                "AABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
                true,
                &["web-1"],
            ),
            card(
                "00000000000000d3",
                "laptop_key",
                "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg",
                false,
                &["web-2"],
            ),
            card(
                "00000000000000d4",
                "yubikey",
                "DAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw",
                false,
                &[],
            ),
            card(
                "00000000000000d5",
                "agent_key",
                "EBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBA",
                false,
                &[],
            ),
            card(
                "00000000000000d6",
                "old_key",
                "FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ",
                false,
                &[],
            ),
        ],
        facts: vec![
            preview_facts(
                KeyAuthority::Account,
                KeyState::Available,
                Some(KeyHolder::Managed),
            ),
            preview_facts(
                KeyAuthority::Account,
                KeyState::NeedsMaterial,
                Some(KeyHolder::Managed),
            ),
            preview_facts(
                KeyAuthority::Account,
                KeyState::NeedsMaterial,
                Some(KeyHolder::Hardware),
            ),
            preview_facts(
                KeyAuthority::Account,
                KeyState::NeedsMaterial,
                Some(KeyHolder::ExternalAgent),
            ),
            preview_facts(KeyAuthority::Account, KeyState::Conflict, None),
        ],
        library: KeyLibrary {
            central: true,
            writes_blocked,
        },
    }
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
