//! The categories that work with the library's owner: the default terminal and known hosts of Connections, Local data, AI
//! access, Diagnostics, and the installation's own state in About.
use crate::i18n::{message, tr};
pub(crate) mod access;
mod activity;
mod ai_access;
pub(crate) use ai_access::migration_card;
mod known_hosts;
use super::{Choices, Settings, choices, frame, navigation::Category, preferences};
use crate::{
    connections::{self, Open},
    ui,
};
use gpui::{
    AnyElement, Context, Div, Entity, PathPromptOptions, PromptLevel, Window, div, prelude::*,
    relative, rems,
};
use gpui_component::{
    ActiveTheme, Disableable,
    select::{Select, SelectEvent},
};
use lunport_service::{desktop_core::system, identity_migration as migration};

pub(super) fn smoke_ai_access(
    core: std::sync::Arc<lunport_service::desktop_core::DesktopCore>,
    window: &mut Window,
    cx: &mut gpui::App,
) -> gpui::AnyView {
    cx.new(|cx| ai_access::AiAccess::smoke(core, window, cx)).into()
}

pub(super) fn activity_page(window: &mut Window, cx: &mut gpui::App) -> gpui::AnyView {
    cx.new(|cx| activity::Activity::new(window, cx)).into()
}

/// The Settings window on AI access, in the state a preview names after `ai`, which the AI access view reads as it is made.
#[cfg(debug_assertions)]
pub(super) fn preview_ai(_state: &str, cx: &mut gpui::App) {
    super::open_at(Some(Category::Ai), cx);
}

/// The AI access category's view, made when it is first shown.
struct Ai {
    access: Option<Entity<ai_access::AiAccess>>,
    /// Draws the settings again as the view changes, for the section of it the Connections category shows.
    _watch: Option<gpui::Subscription>,
}

pub(super) struct Tools {
    busy: bool,
    /// What the last action in a category ended with, shown in that category.
    status: Option<(Category, String)>,
    terminals: Vec<system::TerminalInfo>,
    terminal: Choices<Option<String>>,
    ai: Option<Ai>,
    pub(super) ai_target: Option<&'static str>,
    /// The row of the AI access lists to show when the category is next drawn.
    pub(super) ai_row: Option<super::AiTarget>,
    identities: Option<Entity<known_hosts::KnownHosts>>,
    /// Whether the Known hosts dialog shows made-up OpenSSH entries, as a preview does.
    synthetic: bool,
    show_capabilities: bool,
}

/// The terminal SSH connections open in: Lunport's own, the system's default, or an installed one.
fn current_terminal(cx: &gpui::App) -> Option<String> {
    cx.global::<Settings>()
        .document
        .values
        .terminal_id
        .clone()
        .unwrap_or_else(|| Some("lunport".into()))
}

impl Tools {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let terminals = system::detect_terminals();
        let terminal = choices(
            [
                ("Lunport (in app)".into(), None, Some("lunport".to_owned())),
                ("System default".into(), None, None),
            ]
            .into_iter()
            .chain(
                terminals
                    .iter()
                    .map(|t| (t.label.clone().into(), None, Some(t.id.clone()))),
            ),
            &current_terminal(cx),
            window,
            cx,
        );
        cx.subscribe_in(
            &terminal,
            window,
            |_, _, event: &SelectEvent<Vec<super::Choice<Option<String>>>>, _, cx| {
                if let SelectEvent::Confirm(Some(id)) = event {
                    let id = id.clone();
                    super::SettingsView::change(cx, |v| v.terminal_id = Some(id));
                }
            },
        )
        .detach();
        Self {
            busy: false,
            status: None,
            terminals,
            terminal,
            ai: None,
            ai_target: None,
            ai_row: None,
            identities: None,
            synthetic: false,
            show_capabilities: false,
        }
    }

    fn import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.status = None;
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(tr("Import preferences").into()),
        });
        cx.spawn_in(window, async move |view, cx| {
            let result: Result<Option<String>, String> = async {
                let Some(paths) = picked
                    .await
                    .map_err(|_| tr("The file picker closed."))?
                    .map_err(|e| e.to_string())?
                else {
                    return Ok(None);
                };
                let Some(path) = paths.into_iter().next() else {
                    return Ok(None);
                };
                let values = cx
                    .background_executor()
                    .spawn(async move {
                        let raw = system::read_settings_export(&path)?;
                        preferences::read_transfer(&raw)
                    })
                    .await?;
                let answer = cx
                    .update(|window, cx| {
                        window.prompt(
                            PromptLevel::Warning,
                            tr("Replace all settings?"),
                            Some(
                                tr("Importing replaces every Lunport preference with the contents of the selected file. Your SSH config files are not affected."),
                            ),
                            &[tr("Cancel"), tr("Import")],
                            cx,
                        )
                    })
                    .map_err(|e| e.to_string())?;
                if answer.await.ok() != Some(1) {
                    return Ok(None);
                }
                // Ignore a closed Settings window even if the OS picker or prompt returns late.
                view.update(cx, |_, cx| preferences::replace(values, cx))
                    .map_err(|e| e.to_string())??;
                Ok(Some(tr("Settings imported").into()))
            }
            .await;
            let _ = view.update(cx, |this, cx| this.finish(Category::LocalData, result, cx));
        })
        .detach();
        cx.notify();
    }

    fn export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(core) = cx.global::<Settings>().owner.clone() else {
            return;
        };
        let json = match preferences::transfer_json(cx) {
            Ok(json) => json,
            Err(e) => {
                self.finish(Category::LocalData, Err(e), cx);
                return;
            }
        };
        self.busy = true;
        self.status = None;
        let owner = core.clone();
        let directory = cx
            .background_executor()
            .spawn(async move { owner.export_directory() });
        cx.spawn_in(window, async move |view, cx| {
            let result: Result<Option<String>, String> = async {
                let directory = directory.await?;
                let picked = cx
                    .update(|_, cx| {
                        cx.prompt_for_new_path(&directory, Some("lunport-settings.json"))
                    })
                    .map_err(|e| e.to_string())?;
                let Some(path) = picked
                    .await
                    .map_err(|_| tr("The save dialog closed."))?
                    .map_err(|e| e.to_string())?
                else {
                    return Ok(None);
                };
                let owner = core.clone();
                let target = cx
                    .background_executor()
                    .spawn(async move { owner.review_export_target(&path) })
                    .await?;
                if target.exists() {
                    let name = target
                        .path()
                        .display()
                        .to_string()
                        .escape_debug()
                        .to_string();
                    let answer = cx
                        .update(|window, cx| {
                            window.prompt(
                                PromptLevel::Warning,
                                tr("Replace this preferences export?"),
                                Some(&name),
                                &[tr("Cancel"), tr("Replace")],
                                cx,
                            )
                        })
                        .map_err(|e| e.to_string())?;
                    if answer.await.ok() != Some(1) {
                        return Ok(None);
                    }
                }
                let saved = target.path().display().to_string();
                cx.background_executor()
                    .spawn(async move { core.save_settings_export(&json, target) })
                    .await?;
                Ok(Some(message("Settings exported to {0}", &[&saved.escape_debug()])))
            }
            .await;
            let _ = view.update(cx, |this, cx| this.finish(Category::LocalData, result, cx));
        })
        .detach();
        cx.notify();
    }

    /// Asks for the saved credentials' permission in the same sheet the start shows, as the web interface's Allow… does.
    fn allow_credentials(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        #[cfg(target_os = "macos")]
        if let Some(core) = cx.global::<Settings>().owner.clone() {
            let _ = window;
            crate::identity::reopen_credential_permission(core, cx);
            return;
        }
        self.review_credentials(true, window, cx);
    }

    fn review_credentials(&mut self, allow: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let report = migration::identity_migration_status();
        let prompt = allow.then(|| {
            let detail = message("macOS can ask for permission for each of the {0} saved items. You can finish open sessions before restarting Lunport.", &[&report.credentials_need_permission]);
            window.prompt(PromptLevel::Info, tr("Move saved credentials to this installation?"), Some(&detail), &[tr("Cancel"), tr("Continue")], cx)
        });
        self.busy = true;
        cx.spawn(async move |view, cx| {
            let accepted = match prompt {
                Some(prompt) => prompt.await.ok() == Some(1),
                None => true,
            };
            let result = if accepted {
                cx.background_executor()
                    .spawn(async move {
                        let (_, restart, stopped) =
                            migration::review_credentials(allow).map_err(|e| e.to_string())?;
                        let mut message =
                            stopped.unwrap_or_else(|| tr("Checked saved credentials.").to_owned());
                        if restart {
                            message
                                .push_str(tr(" Quit and reopen Lunport to use the moved credentials."));
                        }
                        Ok(Some(message))
                    })
                    .await
            } else {
                Ok(None)
            };
            let _ = view.update(cx, |this, cx| this.finish(Category::About, result, cx));
        })
        .detach();
        cx.notify();
    }

    fn finish(
        &mut self,
        category: Category,
        result: Result<Option<String>, String>,
        cx: &mut Context<Self>,
    ) {
        self.busy = false;
        self.status = result.unwrap_or_else(Some).map(|text| (category, text));
        cx.notify();
    }

    /// What the last action in `category` ended with, under its controls.
    fn status_of(&self, category: Category, cx: &gpui::App) -> Option<Div> {
        self.status
            .as_ref()
            .filter(|(shown, _)| *shown == category)
            .map(|(_, text)| frame::footnote(text.clone(), cx).mt(rems(0.5)))
    }

    /// The Terminal section of Connections: where SSH connections open, and whether in a new tab.
    pub(super) fn terminal_section(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let current = current_terminal(cx);
        super::sync_choice(&self.terminal, &current, window, cx);
        let new_tab = cx
            .global::<Settings>()
            .document
            .values
            .new_tab_connect
            .unwrap_or(false);
        let in_app = current.as_deref() == Some("lunport");
        let can_tab = match &current {
            Some(id) => self.terminals.iter().find(|t| &t.id == id),
            None => self.terminals.first(),
        }
        .is_some_and(|t| t.supports_new_tab);
        let description = if in_app {
            tr("Lunport opens each connection in its own session tab.")
        } else if can_tab {
            tr("Opens a tab in an existing window instead of a new window.")
        } else {
            tr("The selected terminal doesn’t support opening new tabs.")
        };
        frame::section(
            tr("Terminal"),
            Some(tr("Connect inside Lunport or open an external terminal. Existing terminal sessions stay connected when you switch views.")),
            true,
            cx,
        )
        .child(frame::group(
            [
                frame::row(
                    tr("Default terminal"),
                    None,
                    frame::select_size(Select::new(&self.terminal)),
                    cx,
                ),
                frame::row(
                    tr("Open connections in a new tab"),
                    Some(description.into()),
                    frame::switch(
                        "set-new-tab",
                        in_app || new_tab,
                        !can_tab,
                        move |_, cx| {
                            super::SettingsView::change(cx, |v| v.new_tab_connect = Some(!new_tab))
                        },
                        cx,
                    ),
                    cx,
                ),
            ],
            cx,
        ))
    }

    /// The Known hosts section of Connections, whose button opens the dialog that manages them.
    pub(super) fn known_hosts_section(&mut self, cx: &mut Context<Self>) -> Div {
        frame::section(
            tr("Known hosts"),
            Some(tr("Inspect trusted server fingerprints and manage local OpenSSH host keys.")),
            false,
            cx,
        )
        .child(frame::group(
            [frame::row(
                tr("Saved server identities"),
                Some(tr("Review trusted fingerprints, copy one, or forget an old identity. To verify a server again, use Verify server fingerprint… in its host's editor.").into()),
                ui::small_button("manage-known-hosts", Some("shield-check"), tr("Manage known hosts…"))
                    .outline()
                    .on_click(cx.listener(|this, _, window, cx| this.show_known_hosts(true, window, cx))),
                cx,
            )],
            cx,
        ))
    }

    pub(super) fn show_known_hosts(&mut self, open: bool, window: &mut Window, cx: &mut Context<Self>) {
        let synthetic = self.synthetic;
        self.identities =
            open.then(|| cx.new(|cx| known_hosts::KnownHosts::new(synthetic, window, cx)));
        cx.notify();
    }

    /// Opens the Known hosts dialog with made-up OpenSSH entries instead of this computer's own, for a preview.
    #[cfg(debug_assertions)]
    pub(super) fn preview_known_hosts(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.synthetic = true;
        self.show_known_hosts(true, window, cx);
    }

    /// The Known hosts dialog over the whole window, while it is open.
    pub(super) fn known_hosts_layer(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        let identities = self.identities.clone()?;
        let view = cx.weak_entity();
        let close = move |window: &mut Window, cx: &mut gpui::App| {
            let _ = view.update(cx, |this, cx| this.show_known_hosts(false, window, cx));
        };
        let dismiss = close.clone();
        let dialog = ui::dialog(
            "known-hosts",
            42.,
            [
                ui::dialog_header(tr("Known hosts"), None, cx).into_any_element(),
                ui::dialog_body("known-hosts-body").child(identities).into_any_element(),
                ui::dialog_footer(
                    div().child(
                        ui::button("close-known-hosts", None, tr("Close"))
                            .outline()
                            .on_click(move |_, window, cx| close(window, cx)),
                    ),
                    cx,
                )
                .into_any_element(),
            ],
            cx,
        );
        Some(ui::layer("known-hosts-layer", window, dismiss, dialog).into_any_element())
    }

    /// Local data, AI access or Diagnostics.
    pub(super) fn pane(&mut self, category: Category, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        match category {
            Category::Ai => self.ai_pane(window, cx),
            Category::Diagnostics => self.diagnostics_pane(cx).into_any_element(),
            _ => self.local_data_pane(cx).into_any_element(),
        }
    }

    fn local_data_pane(&mut self, cx: &mut Context<Self>) -> Div {
        let busy = self.busy;
        let button = |id: &'static str, label: &'static str| {
            ui::small_button(id, None, label)
                .h(rems(1.75))
                .outline()
                .disabled(busy)
        };
        let open = |id: &'static str, label: &'static str, action: Open| {
            ui::small_button(id, None, label)
                .h(rems(1.75))
                .outline()
                .on_click(move |_, _, cx| connections::open_in_library(action.clone(), cx))
        };
        frame::pane()
            .child(
                frame::section(
                    tr("Hosts and Groups"),
                    Some(tr("Review changes before adding them to your library. Source files stay intact.")),
                    true, cx,
                )
                .child(frame::group(
                    [
                        frame::row(
                            tr("Import hosts and Groups"),
                            Some(tr("Add from SSH config, a host export or a saved workspace. Shared changes sync to your devices.").into()),
                            open("open-import", tr("Import…"), Open::LibraryFiles), cx,
                        ),
                        frame::row(
                            tr("Export hosts and Groups"),
                            Some(tr("Choose this library or a saved workspace. Passwords, private keys and account credentials are excluded.").into()),
                            open("open-saved-workspaces", tr("Export…"), Open::SavedWorkspaces), cx,
                        ),
                    ], cx,
                )),
            )
            .child(frame::section(
                tr("App preferences"),
                Some(tr("Only on this device. Excludes hosts, SSH configuration, keys and passwords.")),
                false, cx,
            )
            .child(frame::group(
                [
                    frame::row(
                        tr("Import app preferences"),
                        Some(tr("Replace all preferences from a JSON file.").into()),
                        button("import-prefs", tr("Import…"))
                            .on_click(cx.listener(|v, _, w, cx| v.import(w, cx))),
                        cx,
                    ),
                    frame::row(
                        tr("Export app preferences"),
                        Some(tr("Save all preferences to a JSON file.").into()),
                        button("export-prefs", tr("Export…"))
                            .on_click(cx.listener(|v, _, w, cx| v.export(w, cx))),
                        cx,
                    ),
                ],
                cx,
            ))
            .children(self.status_of(Category::LocalData, cx)))
            .child(frame::section(tr("Sync"), None, false, cx).child(frame::group([
                frame::row(
                    tr("Automatic sync"),
                    Some(tr("After sign-in and unlock, shared hosts, Groups, saved SSH passwords and managed private keys sync across approved devices.").into()),
                    open("open-sync", tr("Manage sync"), Open::Sync), cx,
                ),
            ], cx)))
    }

    /// The AI access view, made when a category first shows a part of it. `None` when the library is unavailable.
    fn ai_access(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Option<Entity<ai_access::AiAccess>> {
        if self.ai.is_none() {
            let access = ai_access::AiAccess::new_entity(window, cx);
            let watch = access.as_ref().map(|access| cx.observe(access, |_, _, cx| cx.notify()));
            self.ai = Some(Ai { access, _watch: watch });
        }
        self.ai.as_ref().and_then(|ai| ai.access.clone())
    }

    /// The single-file transfer limit, in the Connections category.
    pub(super) fn file_transfers_section(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Option<Div> {
        let access = self.ai_access(window, cx)?;
        Some(access.update(cx, |access, cx| access.file_transfers(cx)))
    }

    fn ai_pane(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let Some(access) = self.ai_access(window, cx) else {
            return div()
                .text_size(rems(0.875))
                .text_color(cx.theme().muted_foreground)
                .child(tr("The connection library is unavailable."))
                .into_any_element();
        };
        if let Some(target) = self.ai_target.take() {
            access.update(cx, |access, cx| access.show_section(target, cx));
        }
        if let Some(target) = self.ai_row.take() {
            access.update(cx, |access, cx| access.show_row(&target, window, cx));
        }
        frame::pane().child(access).into_any_element()
    }

    fn diagnostics_pane(&mut self, cx: &mut Context<Self>) -> Div {
        let muted = cx.theme().muted_foreground;
        let view = cx.weak_entity();
        let expanded = self.show_capabilities;
        let details = frame::disclosure("workspace-capabilities", tr("AI permissions and approvals"), expanded,
            move |_, cx| {
                let _ = view.update(cx, |tools, cx| {
                    tools.show_capabilities = !tools.show_capabilities;
                    cx.notify();
                });
            }, cx);
        frame::pane()
            .child(
                frame::section(
                    tr("Diagnostic logs"),
                    Some(tr("Local diagnostics for troubleshooting this installation.")),
                    true,
                    cx,
                )
                .child(frame::group(
                    [frame::row(
                        tr("Startup and error logs"),
                        Some(tr("Local startup and error logs. Hosts, credentials and sync codes are excluded.").into()),
                        ui::small_button("logs", None, tr("Open logs")).outline().h(rems(1.75)).on_click(cx.listener(
                            |v, _, _, cx| match system::diagnostics_directory() {
                                Ok(path) => cx.reveal_path(&path.join("app.log")),
                                Err(e) => v.finish(Category::Diagnostics, Err(e), cx),
                            },
                        )),
                        cx,
                    )],
                    cx,
                ))
                .children(self.status_of(Category::Diagnostics, cx)),
            )
            .child(
                frame::section(
                    tr("Workspace capabilities"),
                    Some(tr("This workspace uses Lunport's built-in SSH engine. Use hosts and keys locally without an account, or enable encrypted library sync across your approved devices.")),
                    false,
                    cx,
                )
                .child(details)
                .when(expanded, |section| section.child(
                    div().mt(rems(0.5))
                        .text_size(rems(0.875))
                        .line_height(relative(1.625))
                        .text_color(muted)
                        .child(tr("MCP can inspect hosts allowed individually or through explicitly allowed Groups, and execute SSH commands with Ask approval or explicitly acknowledged Auto-log. Databases can be allowed individually in AI access; direct SQL writes always require confirmation. Connection defaults alone never grant AI access. Both modes can request credentials through Lunport’s native windows for the current connection.")),
                )),
            )
    }

    /// What About shows of this installation: the rename to finish and the saved credentials still to move.
    pub(super) fn installation(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let _ = window;
        let mut parts = Vec::new();
        #[cfg(target_os = "macos")]
        parts.extend(
            crate::installation::settings_entry(cx).map(|entry| entry.into_any_element()),
        );
        let status = migration::identity_migration_status();
        if status.credentials_need_permission > 0 || status.credentials_retry_helps {
            let mut notice = ui::notice(cx)
                .child(
                    div()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .child(tr("Credentials from the earlier installation")),
                )
                .when_some(status.detail, |notice, detail| {
                    notice.child(detail.escape_debug().to_string())
                });
            let mut buttons = div().flex().flex_wrap().gap(rems(0.5));
            if status.credentials_need_permission > 0 {
                buttons = buttons.child(
                    ui::small_button("allow-migration", None, tr("Review credential permissions…"))
                        .outline()
                        .disabled(self.busy)
                        .on_click(cx.listener(|v, _, w, cx| v.allow_credentials(w, cx))),
                );
            }
            if status.credentials_retry_helps {
                buttons = buttons.child(
                    ui::small_button("retry-credentials", None, tr("Retry credential migration"))
                        .outline()
                        .disabled(self.busy)
                        .on_click(cx.listener(|v, _, w, cx| v.review_credentials(false, w, cx))),
                );
            }
            notice = notice.child(buttons);
            parts.push(notice.into_any_element());
        }
        parts.extend(
            self.status_of(Category::About, cx)
                .map(|status| status.into_any_element()),
        );
        parts
    }
}
