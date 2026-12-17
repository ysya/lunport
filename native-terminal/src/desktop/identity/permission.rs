//! The sheet that asks the person's permission for the saved credentials (passwords, keys) Lunport could not move from the earlier
//! version by itself: macOS asks once for each before Lunport may move it. Laid out as the web interface's confirmation dialog: the
//! question and why, what Later means, and Later or Continue in a bar under them.
use crate::i18n::{message, tr};
use crate::ui;
use gpui::{
    AnyElement, AnyWindowHandle, App, Bounds, Context, Div, FontWeight, Global, SharedString, Task,
    TitlebarOptions, Window, WindowBounds, WindowOptions, div, prelude::*, px, relative, rems,
    size,
};
use gpui_component::{ActiveTheme, Disableable, Root, button::ButtonVariants};
use lunport_service::desktop_core::DesktopCore;
use lunport_service::identity_migration::{self as migration, MigrationState, MigrationStatus, Step};
use std::sync::Arc;

const DESCRIPTION: &str = "Lunport could not move these saved passwords and keys from the earlier version by itself. For each one, macOS asks whether Lunport Credential Helper may use it, and may ask for your login password: choose “Always Allow”. Nothing is deleted before its copy is saved.";
const PERMISSION_REMINDER: &str = "They stay where they were, under the earlier version's name, and nothing was deleted. Allow… asks again: choose “Always Allow” when macOS asks. Lunport reminds you each time it starts.";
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
        tr("1 saved item needs your permission once").into()
    } else {
        message("{0} saved items need your permission once", &[&count])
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
    owner: Option<Arc<DesktopCore>>,
    status: Option<MigrationStatus>,
    preview: bool,
    dismissed: bool,
    retrying: bool,
    error: Option<(&'static str, String)>,
}
impl Global for Sheet {}

/// Asks at the start of a desktop that shows its windows, when saved items wait for the person's permission and they have not put
/// them off. A start hidden for a client waits for a start that shows a window.
pub(crate) fn ask(core: Arc<DesktopCore>, hidden: bool, cx: &mut App) {
    if cx.try_global::<Sheet>().is_some_and(|sheet| sheet.preview) {
        return;
    }
    let status = migration::identity_migration_status();
    let sheet = cx.default_global::<Sheet>();
    sheet.owner = Some(core.clone());
    sheet.status = Some(status.clone());
    cx.refresh_windows();
    if hidden {
        return;
    }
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
    cx.default_global::<Sheet>().update_status(status.clone());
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
                sheet.dismissed = false;
                cx.refresh_windows();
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
        let sheet = cx.default_global::<Sheet>();
        sheet.answered = Some(count);
        sheet.dismissed = false;
        if self.core.is_some() {
            sheet.update_status(self.status.clone());
        }
        if !shows(self.count(), Some(count)) {
            cx.default_global::<Sheet>().window = None;
            window.remove_window();
        }
        cx.refresh_windows();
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
            let restart = matches!(&result, Ok((status, true, None)) if status.credentials_need_permission == 0);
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
                            this.error = Some(message("Lunport could not ask macOS about every saved item: {0}", &[&why]));
                            this.status = migration::identity_migration_status();
                        }
                        Err(error) => {
                            this.error = Some(error);
                            this.status = migration::identity_migration_status();
                        }
                    }
                    if this.core.is_some() {
                        cx.default_global::<Sheet>().update_status(this.status.clone());
                        cx.refresh_windows();
                    }
                    cx.notify();
                });
            });
            if restart {
                if let Ok(task) = cx.update(|cx| restart_after_move(core, cx)) {
                    task.await;
                }
            }
        })
        .detach();
    }
}

impl Sheet {
    fn update_status(&mut self, status: MigrationStatus) {
        if self.status.as_ref() != Some(&status) {
            self.dismissed = false;
        }
        self.status = Some(status);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Notice {
    title: String,
    description: String,
    warning: bool,
    allow: bool,
    retry: bool,
}

fn notice_words(status: &MigrationStatus, answered: Option<u32>) -> Option<Notice> {
    if !matches!(status.state, MigrationState::CredentialsPending | MigrationState::Completed) {
        return None;
    }
    let count = status.credentials_need_permission;
    let items = if count == 1 { tr("1 saved item needs").into() } else { message("{0} saved items need", &[&count]) };
    let why = status.detail.as_deref().map(|detail| {
        let detail = detail.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '.' | '…'));
        message(" Why: {0}.", &[&crate::ai_request::reveal(detail)])
    }).unwrap_or_default();
    if status.failed_step == Some(Step::Credentials) {
        let allow = count > 0;
        let retry = status.credentials_retry_helps || !allow;
        let reason = tr("Lunport has not finished moving your saved passwords and keys from the earlier version, so some may be unavailable. Nothing was deleted.");
        let next = match (retry, allow) {
            (true, true) => message(" Retry moves what it can now, and {0} your permission: Allow… asks for it (choose “Always Allow” when macOS asks). Lunport restarts if what it uses has moved.", &[&items]),
            (false, true) => message(" {0} your permission: Allow… asks for it again (choose “Always Allow” when macOS asks), and Lunport restarts if what it uses has moved.", &[&items]),
            _ => tr(" Retry moves them, and Lunport restarts if what it uses has moved.").into(),
        };
        return Some(Notice { title: tr("Saved credentials have not moved yet").into(), description: format!("{reason}{why}{next}"), warning: true, allow, retry });
    }
    if count > 0 && !shows(count, answered_for(status, answered)) {
        let title = if count == 1 { tr("1 saved item still needs your permission").into() } else { message("{0} saved items still need your permission", &[&count]) };
        return Some(Notice { title, description: tr(PERMISSION_REMINDER).into(), warning: false, allow: true, retry: false });
    }
    (status.credentials_left > 0).then(|| {
        let count = status.credentials_left;
        let summary = if count == 1 { tr("1 saved credential stays").into() } else { message("{0} saved credentials stay", &[&count]) };
        Notice { title: message("{0} with the earlier version", &[&summary]),
            description: message("Lunport could not move them, and nothing holds back the rest. Nothing was deleted.{0}", &[&why]),
            warning: false, allow: false, retry: false }
    })
}

const MACOS_ALLOW: &str = "“Always Allow”";

fn permission_words(text: &str) -> Option<impl Iterator<Item = &str>> {
    if crate::i18n::Language::current() != crate::i18n::Language::English {
        return None;
    }
    let start = text.find(MACOS_ALLOW)?;
    let after_quote = start + MACOS_ALLOW.len();
    let end = text[after_quote..].find(char::is_whitespace)
        .map_or(text.len(), |offset| after_quote + offset);
    Some(text[..start].split_whitespace()
        .chain(std::iter::once(&text[start..end]))
        .chain(text[end..].split_whitespace()))
}

// GPUI can break before a closing curly quote. Keep macOS's button label and its punctuation together.
fn permission_paragraph(text: &str) -> Div {
    let Some(words) = permission_words(text) else {
        return div().child(text.to_owned());
    };
    div().flex().flex_wrap().items_start().gap_x(rems(0.21)).children(words.map(|word| {
        div().flex_none().whitespace_nowrap().child(word.to_owned())
    }))
}

pub(super) fn notice(cx: &App) -> Option<AnyElement> {
    let sheet = cx.try_global::<Sheet>()?;
    if sheet.dismissed {
        return None;
    }
    let notice = if let Some((title, reason)) = &sheet.error {
        Notice { title: (*title).into(), description: crate::ai_request::reveal(reason), warning: true, allow: false, retry: false }
    } else {
        notice_words(sheet.status.as_ref()?, sheet.answered)?
    };
    let theme = cx.theme();
    let mut actions = div().flex().flex_wrap().gap(rems(0.5));
    if notice.retry {
        actions = actions.child(ui::small_button("identity-credentials-retry", None, if sheet.retrying { tr("Retrying…") } else { tr("Retry") })
            .outline()
            .disabled(sheet.retrying)
            .on_click(|_, _, cx| retry_credentials(cx)));
    }
    if notice.allow {
        actions = actions.child(ui::small_button("identity-credentials-allow", None, tr("Allow…"))
            .outline().disabled(sheet.retrying)
            .on_click(|_, _, cx| {
                if let Some(core) = cx.global::<Sheet>().owner.clone() {
                    reopen(core, cx);
                } else {
                    #[cfg(debug_assertions)]
                    preview("credential-permission", cx);
                }
            }));
    }
    Some(div().id("identity-credentials-notice").flex().items_start().gap(rems(0.625))
        .p(rems(0.75)).rounded(rems(0.5)).border_1().border_color(theme.border).bg(theme.popover)
        .text_color(theme.popover_foreground)
        .child(ui::icon(if notice.warning { "triangle-alert" } else { "info" }).size(rems(1.)).mt(rems(0.125)))
        .child(div().min_w_0().flex_1().flex().flex_col().gap(rems(0.375))
            .child(div().text_size(rems(0.875)).font_weight(FontWeight::MEDIUM).child(notice.title))
            .child(permission_paragraph(&notice.description)
                .text_size(rems(0.75)).line_height(relative(1.5)).text_color(theme.muted_foreground))
            .when(notice.allow || notice.retry, |part| part.child(actions)))
        .child(ui::icon_button("identity-credentials-dismiss", "close", tr("Dismiss")).on_click(|_, _, cx| {
            let sheet = cx.global_mut::<Sheet>();
            if sheet.error.take().is_none() { sheet.dismissed = true; }
            cx.refresh_windows();
        })).into_any_element())
}

fn retry_credentials(cx: &mut App) {
    let sheet = cx.global_mut::<Sheet>();
    let Some(core) = sheet.owner.clone().filter(|_| !sheet.retrying) else { return };
    sheet.retrying = true;
    cx.refresh_windows();
    let task = cx.background_executor().spawn(async { migration::review_credentials(false) });
    cx.spawn(async move |cx| {
        let result = task.await;
        let restart = matches!(&result, Ok((status, true, None)) if status.credentials_need_permission == 0);
        let _ = cx.update(|cx| {
            let sheet = cx.global_mut::<Sheet>();
            sheet.retrying = false;
            match result {
                Ok((status, _, _)) => sheet.update_status(status),
                Err(error) => sheet.error = Some((tr("Could not move the saved credentials"), error.to_string())),
            }
            cx.refresh_windows();
        });
        if restart && let Ok(task) = cx.update(|cx| restart_after_move(core, cx)) { task.await; }
    }).detach();
}

/// Restart after a completed move, once outstanding saves and queries can finish.
fn restart_after_move(core: Arc<DesktopCore>, cx: &mut App) -> Task<()> {
    cx.spawn(async move |cx| {
        loop {
            match cx.update(|cx| {
                (!crate::connections::workspace_is_saving(cx)).then(|| restart(core.clone(), cx))
            }) {
                Ok(Some(task)) => {
                    if let Err(error) = task.await {
                        let _ = cx.update(|cx| {
                            let sheet = cx.default_global::<Sheet>();
                            sheet.dismissed = false;
                            sheet.error = Some((tr("Restart Lunport"), error));
                            cx.refresh_windows();
                        });
                    }
                    return;
                }
                Ok(None) => cx.background_executor().timer(std::time::Duration::from_millis(200)).await,
                Err(_) => return,
            }
        }
    })
}

/// Restarts Lunport once nothing is being saved, ending this run. Why it cannot, when it cannot.
pub(crate) fn restart(core: Arc<DesktopCore>, cx: &mut App) -> Task<Result<(), String>> {
    if crate::connections::workspace_is_saving(cx) {
        return Task::ready(Err(
            tr("Wait for active queries and workspace saves to finish before restarting.").into(),
        ));
    }
    if crate::updates::begin_workspace_change(cx).is_err() {
        return Task::ready(Err(tr("Finish the pending update before restarting.").into()));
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
                        permission_paragraph(tr(DESCRIPTION))
                            .text_size(rems(0.85))
                            .line_height(relative(1.65))
                            .text_color(muted),
                    ),
            )
            .child(paragraph(tr(LATER).into()).text_color(muted))
            .children(
                self.error
                    .clone()
                    .map(|error| paragraph(error.into()).text_color(danger)),
            );
        let footer = ui::dialog_footer(
            div()
                .child(
                    ui::button("credential-permission-later", None, tr("Later"))
                        .outline()
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, window, cx| this.later(window, cx))),
                )
                .child(
                    ui::button(
                        "credential-permission-continue",
                        None,
                        if busy { tr("Waiting for macOS…") } else { tr("Continue") },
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
    if matches!(state, "credential-permission-reminder" | "credential-permission-warning") {
        let mut status = status;
        if state == "credential-permission-warning" {
            status.failed_step = Some(Step::Credentials);
            status.credentials_retry_helps = true;
        } else {
            status.credentials_permission_put_off = status.credentials_need_permission;
        }
        cx.set_global(Sheet { status: Some(status), preview: true, ..Default::default() });
        cx.refresh_windows();
        return;
    }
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
    fn permission_wrap_keeps_the_macos_button_label_with_its_punctuation() {
        let words = permission_words(DESCRIPTION).unwrap().collect::<Vec<_>>();
        assert!(words.contains(&"“Always Allow”."));
        assert_eq!(words.join(" "), DESCRIPTION);
    }

    #[test]
    fn permission_reminder_appears_after_later_and_a_vault_warning_takes_its_place() {
        let mut status = status(MigrationState::Completed, 2, 0);
        assert!(notice_words(&status, None).is_none());
        let reminder = notice_words(&status, Some(2)).unwrap();
        assert_eq!(reminder.title, "2 saved items still need your permission");
        assert!(reminder.allow && !reminder.retry && !reminder.warning);
        status.failed_step = Some(Step::Credentials);
        let warning = notice_words(&status, Some(2)).unwrap();
        assert_eq!(warning.title, "Saved credentials have not moved yet");
        assert!(warning.allow && !warning.retry && warning.warning);
        status.credentials_retry_helps = true;
        assert!(notice_words(&status, Some(2)).unwrap().retry);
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
