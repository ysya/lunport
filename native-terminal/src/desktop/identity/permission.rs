//! The sheet that asks the person's permission for the saved credentials (passwords, keys) Lunport could not move from the earlier
//! version by itself: macOS asks once for each before Lunport may move it. Laid out as the web interface's confirmation dialog: the
//! question and why, what Later means, and Later or Continue in a bar under them.
use crate::ui;
use gpui::{
    AnyWindowHandle, App, Bounds, Context, FontWeight, Global, PromptLevel, SharedString, Task,
    TitlebarOptions, Window, WindowBounds, WindowOptions, div, prelude::*, px, relative, rems,
    size,
};
use gpui_component::{ActiveTheme, Disableable, Root, button::ButtonVariants};
use lunport_service::desktop_core::DesktopCore;
use lunport_service::identity_migration::{self as migration, MigrationState, MigrationStatus};
use std::sync::Arc;

const DESCRIPTION: &str = "Lunport could not move these saved passwords and keys from the earlier version by itself. For each one, macOS asks whether Lunport Credential Helper may use it, and may ask for your login password: choose “Always Allow”. Nothing is deleted before its copy is saved.";
const LATER: &str = "Later keeps them where they are; Lunport reminds you of them, and Allow… asks again when you are ready.";

/// How many saved items wait for the person's permission, once the app is open; `None` when none wait.
fn waiting(status: &MigrationStatus) -> Option<u32> {
    let open = matches!(
        status.state,
        MigrationState::CredentialsPending | MigrationState::Completed
    );
    (open && status.credentials_need_permission > 0).then_some(status.credentials_need_permission)
}

/// The sheet's question for `count` items.
fn title(count: u32) -> String {
    if count == 1 {
        "1 saved item needs your permission once".into()
    } else {
        format!("{count} saved items need your permission once")
    }
}

/// Whether the sheet shows for `count` items once the person has answered it for `answered`: again only when more wait than they
/// answered for.
fn shows(count: u32, answered: Option<u32>) -> bool {
    count > 0 && answered.is_none_or(|answered| count > answered)
}

/// For how many items the person has answered the sheet: in this run, or else with Later at an earlier start, which the journal
/// remembers unless a vault key waits for permission.
fn answered_for(status: &MigrationStatus, answered: Option<u32>) -> Option<u32> {
    answered.or((status.credentials_permission_put_off > 0).then_some(status.credentials_permission_put_off))
}

/// How far the person has answered the sheet in this run, and its window while it shows.
#[derive(Default)]
struct Sheet {
    answered: Option<u32>,
    window: Option<AnyWindowHandle>,
}
impl Global for Sheet {}

/// Asks at the start of a desktop that shows its windows, when saved items wait for the person's permission and they have not put
/// them off. A start hidden for a client waits for a start that shows a window.
pub(crate) fn ask(core: Arc<DesktopCore>, hidden: bool, cx: &mut App) {
    if hidden {
        return;
    }
    let status = migration::identity_migration_status();
    let Some(count) = waiting(&status) else {
        return;
    };
    let answered = cx.try_global::<Sheet>().and_then(|sheet| sheet.answered);
    if !shows(count, answered_for(&status, answered)) {
        return;
    }
    if let Some(handle) = cx.try_global::<Sheet>().and_then(|sheet| sheet.window)
        && handle.update(cx, |_, window, _| window.activate_window()).is_ok()
    {
        return;
    }
    match open(Some(core), status, |_| {}, cx) {
        Ok(handle) => cx.default_global::<Sheet>().window = Some(handle),
        Err(error) => eprintln!("Could not open the window that asks for saved credentials: {error}"),
    }
}

/// Shows the sheet again when the person asks for it from Settings, as the web interface's Allow… does: even after Later, while
/// saved items still wait for permission.
pub(crate) fn reopen(core: Arc<DesktopCore>, cx: &mut App) {
    let status = migration::identity_migration_status();
    if waiting(&status).is_none() {
        return;
    }
    if let Some(handle) = cx.try_global::<Sheet>().and_then(|sheet| sheet.window)
        && handle.update(cx, |_, window, _| window.activate_window()).is_ok()
    {
        return;
    }
    match open(Some(core), status, |_| {}, cx) {
        Ok(handle) => cx.default_global::<Sheet>().window = Some(handle),
        Err(error) => eprintln!("Could not open the window that asks for saved credentials: {error}"),
    }
}

/// Opens the sheet's window on `status`. `prepare` sees the view before it is first drawn.
fn open(
    core: Option<Arc<DesktopCore>>,
    status: MigrationStatus,
    prepare: impl FnOnce(&mut PermissionView) + 'static,
    cx: &mut App,
) -> Result<AnyWindowHandle, String> {
    let bounds = Bounds::centered(None, size(px(510.), px(310.)), cx);
    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(360.), px(260.))),
            titlebar: Some(TitlebarOptions {
                title: Some("Lunport".into()),
                ..Default::default()
            }),
            ..crate::window_options()
        },
        |window, cx| {
            window.set_window_title("Lunport");
            crate::settings::watch_window(window);
            let view = cx.new(|_| {
                let mut view = PermissionView {
                    core,
                    status,
                    busy: false,
                    error: None,
                };
                prepare(&mut view);
                view
            });
            // Closing the window while nothing runs is Later; while macOS asks, it stays.
            let weak = view.downgrade();
            window.on_window_should_close(cx, move |_, cx| {
                let Some(view) = weak.upgrade() else {
                    return true;
                };
                if view.read(cx).busy {
                    return false;
                }
                let count = view.update(cx, |view, _| view.put_off());
                let sheet = cx.default_global::<Sheet>();
                sheet.answered = Some(count);
                sheet.window = None;
                true
            });
            cx.new(|cx| Root::new(view, window, cx))
        },
    )
    .map(Into::into)
    .map_err(|error| error.to_string())
}

struct PermissionView {
    /// The owner that restarts Lunport when what it uses has moved; none for a preview, which moves nothing.
    core: Option<Arc<DesktopCore>>,
    status: MigrationStatus,
    busy: bool,
    error: Option<String>,
}

impl PermissionView {
    fn count(&self) -> u32 {
        waiting(&self.status).unwrap_or_default()
    }

    /// The person answered for `count` items: the sheet stays away for as many, and its window goes once nothing more waits.
    fn answered(&mut self, count: u32, window: &mut Window, cx: &mut Context<Self>) {
        cx.default_global::<Sheet>().answered = Some(count);
        if !shows(self.count(), Some(count)) {
            cx.default_global::<Sheet>().window = None;
            window.remove_window();
        }
    }

    /// Remembers Later for the items that wait now, on a thread of its own, and says for how many. Not remembered (another Lunport
    /// holds the migration's lock, say), the next start asks again.
    fn put_off(&self) -> u32 {
        if self.core.is_some() {
            std::thread::spawn(|| {
                if let Err(error) = migration::put_off_credentials() {
                    eprintln!("[identity-migration] Later was not remembered: {error}");
                }
            });
        }
        self.count()
    }

    /// Later: the saved items stay where they are, and later starts offer the reminder instead of the sheet.
    fn later(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let count = self.put_off();
        self.answered(count, window, cx);
    }

    /// Continue: macOS asks once for each saved item, then the credential step runs again. A preview moves nothing.
    fn allow(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(core) = self.core.clone().filter(|_| !self.busy) else {
            return;
        };
        self.busy = true;
        self.error = None;
        cx.notify();
        let handle = window.window_handle();
        cx.spawn(async move |view, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { migration::review_credentials(true).map_err(|e| e.to_string()) })
                .await;
            let restart = matches!(result, Ok((_, true, _)));
            let _ = cx.update_window(handle, |_, window, cx| {
                let _ = view.update(cx, |this, cx| {
                    this.busy = false;
                    match result {
                        Ok((status, _, None)) => {
                            let count = status.credentials_need_permission;
                            this.status = status;
                            this.answered(count, window, cx);
                        }
                        // A run that stopped part way may still have moved some: the sheet counts what still waits, and says why it
                        // stopped.
                        Ok((_, _, Some(why))) => {
                            this.error = Some(format!(
                                "Lunport could not ask macOS about every saved item: {why}"
                            ));
                            this.status = migration::identity_migration_status();
                        }
                        Err(error) => {
                            this.error = Some(error);
                            this.status = migration::identity_migration_status();
                        }
                    }
                    cx.notify();
                });
            });
            if restart {
                let _ = cx.update(|cx| offer_restart(core, cx));
            }
        })
        .detach();
    }
}

/// Lunport uses the moved credentials from its next start. The web interface restarts by itself; this desktop asks first, so that
/// open sessions can be finished.
fn offer_restart(core: Arc<DesktopCore>, cx: &mut App) {
    let Some(window) = cx.active_window().or_else(|| cx.windows().into_iter().next()) else {
        return;
    };
    let _ = window.update(cx, |_, window, cx| {
        let answer = window.prompt(
            PromptLevel::Info,
            "Restart Lunport to use the moved credentials?",
            Some("Restarting ends active SSH sessions and interrupts AI requests. Save your work first."),
            &["Later", "Restart"],
            cx,
        );
        cx.spawn(async move |cx| {
            if answer.await.ok() != Some(1) {
                return;
            }
            let restarted = cx.update(|cx| restart(core, cx));
            if let Ok(task) = restarted
                && let Err(error) = task.await
            {
                eprintln!("[identity-migration] Lunport could not restart: {error}");
            }
        })
        .detach();
    });
}

/// Restarts Lunport once nothing is being saved, ending this run. Why it cannot, when it cannot.
pub(crate) fn restart(core: Arc<DesktopCore>, cx: &mut App) -> Task<Result<(), String>> {
    if crate::connections::workspace_is_saving(cx) {
        return Task::ready(Err(
            "Wait for active queries and workspace saves to finish before restarting.".into(),
        ));
    }
    if crate::updates::begin_workspace_change(cx).is_err() {
        return Task::ready(Err("Finish the pending update before restarting.".into()));
    }
    let task = cx
        .background_executor()
        .spawn(async move { core.restart_on_exit() });
    cx.spawn(async move |cx| match task.await {
        Ok(()) => {
            let _ = cx.update(|cx| cx.quit());
            Ok(())
        }
        Err(reason) => {
            let _ = cx.update(crate::updates::cancel_workspace_change);
            Err(reason)
        }
    })
}

impl Render for PermissionView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let (muted, danger) = (theme.muted_foreground, theme.danger);
        let busy = self.busy;
        let paragraph = |text: SharedString| {
            div()
                .flex_none()
                .text_size(rems(0.875))
                .line_height(rems(1.25))
                .child(text)
        };
        let body = div()
            .id("credential-permission-body")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(rems(1.))
            .pt(rems(1.4))
            .px(rems(1.5))
            .pb(rems(1.4))
            .child(
                div()
                    .flex_none()
                    .flex()
                    .flex_col()
                    .gap(rems(0.55))
                    .child(
                        div()
                            .text_size(rems(1.15))
                            .line_height(relative(1.4))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title(self.count())),
                    )
                    .child(
                        div()
                            .text_size(rems(0.85))
                            .line_height(relative(1.65))
                            .text_color(muted)
                            .child(DESCRIPTION),
                    ),
            )
            .child(paragraph(LATER.into()).text_color(muted))
            .children(
                self.error
                    .clone()
                    .map(|error| paragraph(error.into()).text_color(danger)),
            );
        let footer = ui::dialog_footer(
            div()
                .child(
                    ui::button("credential-permission-later", None, "Later")
                        .outline()
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, window, cx| this.later(window, cx))),
                )
                .child(
                    ui::button(
                        "credential-permission-continue",
                        None,
                        if busy { "Waiting for macOS…" } else { "Continue" },
                    )
                    .primary()
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, window, cx| this.allow(window, cx))),
                ),
            cx,
        );
        let theme = cx.theme();
        div()
            .id("credential-permission")
            .size_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .bg(theme.popover)
            .text_color(theme.popover_foreground)
            .child(body)
            .child(footer)
    }
}

/// The sheet in the state the preview names, on a made-up status, moving nothing: `credential-permission` for two items,
/// `credential-permission-one` for one, `credential-permission-busy` while macOS asks and `credential-permission-error` after a run
/// that stopped part way.
#[cfg(debug_assertions)]
pub(crate) fn preview(state: &str, cx: &mut App) {
    let status = MigrationStatus {
        state: MigrationState::CredentialsPending,
        old_path: None,
        new_path: None,
        detail: None,
        failed_step: None,
        credentials_left: 0,
        credentials_need_permission: if state == "credential-permission-one" { 1 } else { 2 },
        credentials_retry_helps: false,
        credentials_permission_put_off: 0,
    };
    let busy = state == "credential-permission-busy";
    let error = (state == "credential-permission-error").then(|| {
        "Lunport could not ask macOS about every saved item: the request was canceled.".to_owned()
    });
    let prepare = move |view: &mut PermissionView| {
        view.busy = busy;
        view.error = error;
    };
    match open(None, status, prepare, cx) {
        // In front of the library window, so that it is drawn as it changes.
        Ok(handle) => {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
        }
        Err(error) => eprintln!("Could not open the preview of {state}: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(state: MigrationState, need: u32, put_off: u32) -> MigrationStatus {
        MigrationStatus {
            state,
            old_path: None,
            new_path: None,
            detail: None,
            failed_step: None,
            credentials_left: 0,
            credentials_need_permission: need,
            credentials_retry_helps: false,
            credentials_permission_put_off: put_off,
        }
    }

    #[test]
    fn the_sheet_asks_once_the_app_is_open_for_every_item_that_waits() {
        for state in [MigrationState::Completed, MigrationState::CredentialsPending] {
            assert_eq!(waiting(&status(state, 3, 0)), Some(3));
        }
        assert_eq!(title(3), "3 saved items need your permission once");
        assert_eq!(title(1), "1 saved item needs your permission once");
        assert_eq!(waiting(&status(MigrationState::Completed, 0, 0)), None);
        for state in [MigrationState::NotNeeded, MigrationState::Deferred, MigrationState::Conflict] {
            assert_eq!(waiting(&status(state, 2, 0)), None);
        }
    }

    #[test]
    fn the_sheet_shows_again_only_when_more_wait_than_were_answered_for() {
        assert!(shows(2, None));
        assert!(!shows(0, None));
        assert!(!shows(2, Some(2)));
        assert!(!shows(1, Some(2)));
        assert!(shows(3, Some(2)));
        // Later at an earlier start counts until this run answers; none put off is no answer.
        assert_eq!(answered_for(&status(MigrationState::Completed, 2, 2), None), Some(2));
        assert_eq!(answered_for(&status(MigrationState::Completed, 2, 0), None), None);
        assert_eq!(answered_for(&status(MigrationState::Completed, 2, 2), Some(0)), Some(0));
    }
}
