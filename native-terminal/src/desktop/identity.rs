//! A blocked profile opens only its migration window, before creating a Records owner.
use gpui::{
    App, Application, Bounds, Context, PromptLevel, TitlebarOptions, Window, WindowBounds,
    WindowOptions, div, prelude::*, px, size,
};
use gpui_component::{Disableable, Root, button::Button};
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
            "Open Lunport to review the pending library migration before connecting.".into(),
        );
    }
    let status = migration::identity_migration_status();
    Application::new().run(move |cx: &mut App| {
        gpui_component::init(cx);
        lunport_terminal_replay::quit_after_last_window(cx);
        let bounds = Bounds::centered(None, size(px(600.), px(400.)), cx);
        let opened = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Library migration".into()),
                    ..Default::default()
                }),
                ..crate::window_options()
            },
            |window, cx| {
                window.set_window_title("Library migration");
                let panel = cx.new(|_| Folders {
                    status,
                    busy: false,
                    error: None,
                });
                let weak = panel.downgrade();
                window.on_window_should_close(cx, move |_, cx| {
                    !weak.upgrade().is_some_and(|view| view.read(cx).busy)
                });
                cx.new(|cx| Root::new(panel, window, cx))
            },
        );
        if opened.is_ok() {
            cx.activate(true);
        } else {
            eprintln!("Could not open the library migration window.");
            cx.quit();
        }
    });
    Ok(true)
}

struct Folders {
    status: MigrationStatus,
    busy: bool,
    error: Option<String>,
}

impl Folders {
    fn apply(&mut self, action: FolderAction, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let confirm = match action {
            FolderAction::Retry => None,
            FolderAction::Choose(ConflictChoice::UseOldData) => Some((
                "Use the earlier library?",
                "Lunport will set aside the current folder and move the earlier library into its place.",
            )),
            FolderAction::Choose(ConflictChoice::KeepNew) => Some((
                "Keep the current library?",
                "The earlier folder and its saved credentials will stay in their original location.",
            )),
            FolderAction::LeaveFolder => Some((
                "Leave this folder in its original location?",
                "Lunport will record this choice and continue the migration.",
            )),
        };
        self.busy = true;
        self.error = None;
        let prompt = confirm.map(|(title, detail)| {
            window.prompt(
                PromptLevel::Warning,
                title,
                Some(detail),
                &["Cancel", "Continue"],
                cx,
            )
        });
        cx.spawn(async move |view, cx| {
            let accepted = match prompt {
                Some(prompt) => prompt.await.ok() == Some(1),
                None => true,
            };
            let result = if accepted {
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
        let launch =
            std::env::current_exe().and_then(|exe| std::process::Command::new(exe).spawn());
        match launch {
            Ok(_) => cx.quit(),
            Err(_) => {
                self.error = Some(
                    "Could not reopen Lunport. Close this window and open the app again.".into(),
                );
                cx.notify();
            }
        }
    }

    fn button(&self, label: &'static str, action: FolderAction, cx: &mut Context<Self>) -> Button {
        Button::new(label)
            .label(label)
            .disabled(self.busy)
            .on_click(cx.listener(move |v, _, w, cx| v.apply(action, w, cx)))
    }
}

impl Render for Folders {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut body = div()
            .id("folder-migration")
            .size_full()
            .overflow_y_scroll()
            .p_5()
            .flex()
            .flex_col()
            .items_start()
            .gap_3();
        match self.status.state {
            MigrationState::Conflict => {
                body = body
                    .child("Choose the library to use")
                    .child(format!(
                        "Earlier folder: {}",
                        self.status
                            .old_path
                            .as_deref()
                            .unwrap_or_default()
                            .escape_debug()
                    ))
                    .child(format!(
                        "Current folder: {}",
                        self.status
                            .new_path
                            .as_deref()
                            .unwrap_or_default()
                            .escape_debug()
                    ))
                    .child(self.button(
                        "Use earlier library…",
                        FolderAction::Choose(ConflictChoice::UseOldData),
                        cx,
                    ))
                    .child(self.button(
                        "Keep current library…",
                        FolderAction::Choose(ConflictChoice::KeepNew),
                        cx,
                    ));
            }
            MigrationState::Deferred => {
                body = body
                    .child("Library migration is waiting")
                    .when_some(self.status.detail.clone(), |el, detail| {
                        el.child(detail.escape_debug().to_string())
                    })
                    .child(self.button("Try again", FolderAction::Retry, cx));
                if matches!(
                    self.status.failed_step,
                    Some(Step::WebKitStore | Step::BackupsRoot)
                ) {
                    body = body.child(self.button(
                        "Leave folder in place…",
                        FolderAction::LeaveFolder,
                        cx,
                    ));
                }
            }
            _ => {
                body = body.child("Your library folders are ready.").child(
                    Button::new("open")
                        .label("Open Lunport")
                        .on_click(cx.listener(|this, _, _, cx| this.start(cx))),
                );
            }
        }
        body.when(self.busy, |el| el.child("Checking library folders…"))
            .when_some(self.error.clone(), |el, error| el.child(error))
    }
}
