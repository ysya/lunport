//! A blocked profile opens only its migration window, before creating a Records owner. The window is laid out as the web
//! interface's page for a move that has not finished: the product's mark over the title, what happened, and the ways on.
//! Saved credentials that wait for the person's permission once the app is open (macOS only) are asked for in a sheet of their own.
use crate::i18n::{message, tr};
#[cfg(target_os = "macos")]
mod permission;
pub(crate) mod mcp_notice;
#[cfg(target_os = "macos")]
pub(crate) use permission::{ask as ask_credential_permission, reopen as reopen_credential_permission, restart};
#[cfg(all(debug_assertions, target_os = "macos"))]
pub(crate) use permission::preview as preview_credential_permission;
use crate::ai_request::reveal;
use crate::ui;
use gpui::{
    AnyWindowHandle, App, Application, Bounds, Context, Div, FontWeight, PromptLevel,
    SharedString, TitlebarOptions, Window, WindowBounds, WindowOptions, div, prelude::*, px,
    relative, rems, size,
};
use gpui_component::{ActiveTheme, Disableable, Root, button::ButtonVariants};
use lunport_service::identity_migration::{
    self as migration, ConflictChoice, Entry, FolderAction, MigrationState, MigrationStatus, Step,
};

pub(crate) fn preflight(hidden: bool) -> Result<bool, String> {
    let outcome = migration::run_before_startup(Entry::Desktop, hidden);
    if !outcome.blocks_startup() {
        #[cfg(target_os = "macos")]
        {
            lunport_service::macos_install::prepare_desktop_launch();
            lunport_service::macos_install::repair_login();
        }
        return Ok(false);
    }
    if hidden {
        return Err(
            tr("Open Lunport to review the pending library migration before connecting.").into(),
        );
    }
    let status = migration::identity_migration_status();
    Application::new().run(move |cx: &mut App| {
        gpui_component::init(cx);
        lunport_terminal_replay::quit_after_last_window(cx);
        if open(status, false, cx).is_ok() {
            cx.activate(true);
        } else {
            eprintln!("Could not open the library migration window.");
            cx.quit();
        }
    });
    Ok(true)
}

/// Opens the migration window on `status`. A preview's window changes nothing and starts nothing.
fn open(status: MigrationStatus, preview: bool, cx: &mut App) -> Result<AnyWindowHandle, String> {
    let bounds = Bounds::centered(None, size(px(600.), px(400.)), cx);
    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("Lunport".into()),
                ..Default::default()
            }),
            ..crate::window_options()
        },
        move |window, cx| {
            window.set_window_title("Lunport");
            let panel = cx.new(|_| Folders {
                status,
                busy: false,
                retrying: false,
                error: None,
                preview,
            });
            let weak = panel.downgrade();
            window.on_window_should_close(cx, move |_, cx| {
                !weak.upgrade().is_some_and(|view| view.read(cx).busy)
            });
            cx.new(|cx| Root::new(panel, window, cx))
        },
    )
    .map(Into::into)
    .map_err(|error| error.to_string())
}

struct Folders {
    status: MigrationStatus,
    busy: bool,
    /// Whether what keeps the window busy is a retry, which its button says.
    retrying: bool,
    error: Option<String>,
    /// Whether the window is a preview, which neither moves a folder nor starts the app.
    preview: bool,
}

/// What failed to move, and, for a folder the app can start without, what starting without it means.
fn folder(step: Step) -> Option<(&'static str, Option<&'static str>)> {
    match step {
        Step::DataRoot => Some((tr("Lunport could not move its data folder."), None)),
        Step::BackupsRoot => Some((
            tr("Lunport could not move the folder with its backups of your SSH configuration."),
            Some(tr("Earlier backups of your SSH configuration stay in the old folder.")),
        )),
        Step::WebKitStore => Some((
            tr("Lunport could not move the folder with its interface settings (theme, update channel and sidebar)."),
            Some(tr("The theme, update channel and sidebar start from their defaults.")),
        )),
        _ => None,
    }
}

impl Folders {
    fn apply(&mut self, action: FolderAction, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let without = self
            .status
            .failed_step
            .and_then(folder)
            .and_then(|(_, without)| without)
            .unwrap_or_default();
        let confirm = match action {
            FolderAction::Retry => None,
            FolderAction::Choose(ConflictChoice::UseOldData) => Some((
                tr("Use the data from the earlier version?").to_owned(),
                tr("The new folders are moved aside next to them first, so nothing is deleted.").to_owned(),
                tr("Use earlier data"),
            )),
            FolderAction::Choose(ConflictChoice::KeepNew) => Some((
                tr("Keep the data in the new folder?").to_owned(),
                tr("The earlier folder stays where it is, unchanged, and Lunport stops asking.").to_owned(),
                tr("Keep new data"),
            )),
            FolderAction::LeaveFolder => Some((
                tr("Continue without moving this folder?").to_owned(),
                message("The folder stays where it is, unchanged, so nothing is deleted. {0}", &[&without]),
                tr("Continue without moving"),
            )),
        };
        self.busy = true;
        self.retrying = matches!(action, FolderAction::Retry);
        self.error = None;
        let prompt = confirm.map(|(title, detail, action)| {
            window.prompt(
                PromptLevel::Warning,
                &title,
                Some(detail.trim_end()),
                &[tr("Cancel"), action],
                cx,
            )
        });
        let preview = self.preview;
        cx.spawn(async move |view, cx| {
            let accepted = match prompt {
                Some(prompt) => prompt.await.ok() == Some(1),
                None => true,
            };
            let result = if accepted && !preview {
                Some(
                    cx.background_executor()
                        .spawn(async move {
                            migration::apply_folder_action(action).map_err(|e| e.to_string())
                        })
                        .await,
                )
            } else {
                None
            };
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                this.retrying = false;
                match result {
                    Some(Ok(status)) => this.status = status,
                    Some(Err(error)) => {
                        this.error = Some(error);
                        this.status = migration::identity_migration_status();
                    }
                    None => {}
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn start(&mut self, cx: &mut Context<Self>) {
        if self.preview {
            return;
        }
        let launch =
            std::env::current_exe().and_then(|exe| std::process::Command::new(exe).spawn());
        match launch {
            Ok(_) => cx.quit(),
            Err(_) => {
                self.error = Some(
                    tr("Could not reopen Lunport. Close this window and open the app again.").into(),
                );
                cx.notify();
            }
        }
    }

    fn button(
        &self,
        id: &'static str,
        label: &'static str,
        action: FolderAction,
        cx: &mut Context<Self>,
    ) -> gpui_component::button::Button {
        ui::button(id, None, label)
            .disabled(self.busy)
            .on_click(cx.listener(move |v, _, w, cx| v.apply(action, w, cx)))
    }
}

/// A paragraph of the page, in the muted colour.
fn paragraph(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .text_size(rems(0.875))
        .line_height(rems(1.25))
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// A folder's path under what it is.
fn path(term: &'static str, value: Option<&str>, cx: &App) -> Div {
    div()
        .child(
            div()
                .text_size(rems(0.875))
                .line_height(rems(1.25))
                .text_color(cx.theme().muted_foreground)
                .child(term),
        )
        .child(
            div()
                .text_size(rems(0.75))
                .line_height(rems(1.))
                .font_family(ui::mono(cx))
                .child(reveal(value.unwrap_or_default())),
        )
}

impl Render for Folders {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let (muted, danger) = (theme.muted_foreground, theme.danger);
        let failed = self.status.failed_step.and_then(folder);
        let title = match self.status.state {
            MigrationState::Conflict => tr("Choose which Lunport data to keep"),
            MigrationState::Deferred => tr("Finish moving your Lunport data"),
            _ => tr("Your library folders are ready."),
        };
        let mut column = div()
            .w_full()
            .max_w(rems(32.))
            .flex()
            .flex_col()
            .gap(rems(1.))
            .child(
                ui::icon("lunport")
                    .size(rems(3.))
                    .text_color(theme.primary),
            )
            .child(
                div()
                    .text_size(rems(1.333333))
                    .line_height(relative(1.4))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title),
            );
        let detail = self.status.detail.clone().map(|detail| {
            div()
                .text_size(rems(0.75))
                .line_height(rems(1.))
                .text_color(muted)
                .child(reveal(&detail))
        });
        match self.status.state {
            MigrationState::Conflict => {
                column = column
                    .child(paragraph(
                        tr("Lunport found data both in the folder an earlier version used and in its new folder. Nothing was merged or changed."),
                        cx,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(rems(0.5))
                            .child(path(tr("Earlier version"), self.status.old_path.as_deref(), cx))
                            .child(path(tr("New folder"), self.status.new_path.as_deref(), cx)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(rems(0.5))
                            .child(
                                self.button(
                                    "use-earlier-data",
                                    tr("Use the earlier data…"),
                                    FolderAction::Choose(ConflictChoice::UseOldData),
                                    cx,
                                )
                                .outline(),
                            )
                            .child(
                                self.button(
                                    "keep-new-data",
                                    tr("Keep the new data…"),
                                    FolderAction::Choose(ConflictChoice::KeepNew),
                                    cx,
                                )
                                .outline(),
                            ),
                    );
            }
            MigrationState::Deferred => {
                column = match (self.status.failed_step, failed) {
                    (Some(_), None) => column.child(paragraph(
                        tr("Lunport could not finish moving its data. Nothing has been deleted or merged."),
                        cx,
                    )),
                    (None, _) => column
                        .child(paragraph(
                            tr("This version of Lunport keeps your hosts, keys and settings in a new folder. Another Lunport window, or an AI client connected to an earlier Lunport, is still using the old folder, so the move could not finish."),
                            cx,
                        ))
                        .child(paragraph(
                            tr("Quit other Lunport windows and AI client connections, then retry. Nothing has been deleted or merged."),
                            cx,
                        )),
                    (Some(_), Some((what, without))) => column
                        .child(paragraph(
                            message("{0} Nothing has been deleted or merged.", &[&what]),
                            cx,
                        ))
                        .when(without.is_some(), |column| {
                            column.child(paragraph(
                                tr("Retry, or continue without moving it: the folder stays where it is, unchanged."),
                                cx,
                            ))
                        }),
                };
                // Only the folders the app can start without may stay where they are.
                let leave = matches!(
                    self.status.failed_step,
                    Some(Step::WebKitStore | Step::BackupsRoot)
                );
                column = column.children(detail).child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(rems(0.5))
                        .child(
                            self.button(
                                "retry",
                                if self.retrying { tr("Retrying…") } else { tr("Retry") },
                                FolderAction::Retry,
                                cx,
                            )
                            .primary(),
                        )
                        .when(leave, |buttons| {
                            buttons.child(
                                self.button(
                                    "leave-folder",
                                    tr("Continue without moving…"),
                                    FolderAction::LeaveFolder,
                                    cx,
                                )
                                .outline(),
                            )
                        }),
                );
            }
            _ => {
                column = column.child(
                    div().flex().child(
                        ui::button("open", None, tr("Open Lunport"))
                            .primary()
                            .on_click(cx.listener(|this, _, _, cx| this.start(cx))),
                    ),
                );
            }
        }
        let column = column
            .when_some(self.error.clone(), |column, error| {
                column.child(
                    div()
                        .text_size(rems(0.875))
                        .line_height(rems(1.25))
                        .text_color(danger)
                        .child(error),
                )
            });
        let theme = cx.theme();
        div()
            .id("folder-migration")
            .size_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .p(rems(2.))
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(column)
    }
}

/// The migration window in the state the preview names, on a made-up status: `migration` waits for another Lunport,
/// `migration-folder` could not move a folder the app can start without, `migration-conflict` found data in both places and
/// `migration-ready` has finished. Its buttons change nothing.
#[cfg(debug_assertions)]
pub(crate) fn preview(state: &str, cx: &mut App) {
    let mut status = MigrationStatus {
        state: MigrationState::Deferred,
        old_path: None,
        new_path: None,
        detail: Some("Another Lunport process holds the migration lock.".into()),
        failed_step: None,
        credentials_left: 0,
        credentials_need_permission: 0,
        credentials_retry_helps: false,
        credentials_permission_put_off: 0,
    };
    match state {
        "migration-folder" => {
            status.failed_step = Some(Step::WebKitStore);
            status.detail = Some("Permission denied (os error 13)".into());
        }
        "migration-conflict" => {
            status.state = MigrationState::Conflict;
            status.detail = None;
            status.old_path = Some("/home/example/.local/share/lunport-earlier".into());
            status.new_path = Some("/home/example/.local/share/lunport".into());
        }
        "migration-ready" => {
            status.state = MigrationState::Completed;
            status.detail = None;
        }
        _ => {}
    }
    match open(status, true, cx) {
        // In front of the library window, so that it is drawn as it changes.
        Ok(handle) => {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
        }
        Err(error) => eprintln!("Could not open the preview of {state}: {error}"),
    }
}
