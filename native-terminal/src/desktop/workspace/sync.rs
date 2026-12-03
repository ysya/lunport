//! Foreground account management, laid out as the web interface's Sync page. Opening the page reads only local status.
mod account;
mod devices;
pub(super) mod layout;
#[cfg(debug_assertions)]
mod preview;
mod reviews;
mod separate;
mod smoke;
use super::library_files::{LibraryFiles, TransferEvent};
use crate::ui;
use gpui::{
    AnyElement, AnyWindowHandle, App, Context, Entity, FocusHandle, FontWeight, PromptLevel,
    SharedString, Subscription, Window, div, prelude::*, px, rems,
};
use gpui_component::{
    ActiveTheme, Disableable,
    button::ButtonVariants,
    input::{Input, InputEvent, InputState},
};
use layout::{boxed, disclosure, small, text, workflow_page};
use lunport_service::desktop_core::{
    DesktopCore,
    sync_ui::{
        AccountDevices, BrowserOperation, LoginMethod, MembershipDevices, Status, SyncAction,
        SyncResult, same_scope,
    },
};
pub(super) use smoke::smoke;
use std::{sync::Arc, time::Duration};

pub(super) struct SyncDocument {
    core: Arc<DesktopCore>,
    focus: FocusHandle,
    service: Entity<InputState>,
    /// The account service of a configured library, edited to change server.
    change_origin: Option<Entity<InputState>>,
    passwords: Option<(Entity<InputState>, Entity<InputState>)>,
    status: Option<Status>,
    methods: Option<(String, bool, bool)>,
    accounts: Option<AccountDevices>,
    membership: Option<MembershipDevices>,
    reviews: reviews::Reviews,
    review_generation: u64,
    cooldown: Option<gpui::Task<()>>,
    notice: Option<String>,
    error: Option<String>,
    /// Whether the error is the page's own check of what was typed, shown as it is rather than as a sync problem.
    local_error: bool,
    loading: bool,
    dirty: bool,
    working: bool,
    confirming: bool,
    browser: Option<Arc<BrowserOperation>>,
    /// A sign-in that waits for the server's sign-in methods, in the window that asked for it.
    sign_in_after_discovery: Option<(AnyWindowHandle, LoginMethod)>,
    /// The disclosures that are open: account and device settings, encryption membership, and a problem's technical details.
    settings_open: bool,
    membership_open: bool,
    details_open: bool,
    /// The dialog of saved workspaces and exports, while it is open.
    transfer: Option<(Entity<LibraryFiles>, Subscription)>,
    #[cfg(debug_assertions)]
    preview: Option<preview::Preview>,
}

impl SyncDocument {
    pub(super) fn new(core: Arc<DesktopCore>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut events = core.library_changes();
        cx.spawn(async move |view, cx| {
            while events.changed().await.is_ok() {
                if view.update(cx, |view, cx| view.refresh(cx)).is_err() {
                    break;
                }
            }
        })
        .detach();
        cx.observe_window_activation(window, |view, window, cx| {
            if window.is_window_active() {
                view.refresh(cx);
            } else {
                view.clear_secrets(cx);
            }
        })
        .detach();
        let service =
            cx.new(|cx| InputState::new(window, cx).placeholder("https://sync.example.com"));
        cx.subscribe(&service, |_, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        })
        .detach();
        let mut doc = Self {
            core,
            focus: cx.focus_handle(),
            service,
            change_origin: None,
            passwords: None,
            status: None,
            methods: None,
            accounts: None,
            membership: None,
            reviews: Default::default(),
            review_generation: 0,
            cooldown: None,
            notice: None,
            error: None,
            local_error: false,
            working: false,
            confirming: false,
            loading: false,
            dirty: false,
            browser: None,
            sign_in_after_discovery: None,
            settings_open: false,
            membership_open: false,
            details_open: false,
            transfer: None,
            #[cfg(debug_assertions)]
            preview: None,
        };
        doc.refresh(cx);
        doc
    }

    pub(super) fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
    pub(super) fn busy(&self) -> bool {
        self.working || self.confirming
    }
    /// Whether the page or its dialog is in the middle of a change.
    pub(super) fn saving(&self, cx: &App) -> bool {
        self.busy()
            || self
                .transfer
                .as_ref()
                .is_some_and(|(files, _)| files.read(cx).busy)
    }
    pub(super) fn clear_secrets(&mut self, cx: &mut Context<Self>) {
        #[cfg(debug_assertions)]
        if self.preview.is_some() {
            return;
        }
        self.passwords = None;
        self.reviews = Default::default();
        self.review_generation += 1;
        cx.notify();
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        #[cfg(debug_assertions)]
        if self.preview.is_some() {
            return;
        }
        if self.loading || self.working {
            self.dirty = true;
            return;
        }
        self.loading = true;
        self.dirty = false;
        let core = self.core.clone();
        let read = cx
            .background_executor()
            .spawn(async move { core.sync_status() });
        cx.spawn(async move |view, cx| {
            let result = read.await;
            let _ = view.update(cx, |view, cx| {
                view.loading = false;
                if view.working {
                    view.dirty = true;
                    return;
                }
                if view.dirty {
                    view.refresh(cx);
                    return;
                }
                view.apply_status(result, cx);
                view.follow_up(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_status(&mut self, result: Result<Status, String>, cx: &mut Context<Self>) {
        #[cfg(debug_assertions)]
        if self.preview.is_some() {
            return;
        }
        let status = match result {
            Ok(status) => status,
            Err(error) => {
                self.status = None;
                self.clear_secrets(cx);
                self.accounts = None;
                self.membership = None;
                self.methods = None;
                self.change_origin = None;
                self.set_error(error, false);
                return;
            }
        };
        if self
            .status
            .as_ref()
            .is_none_or(|last| !same_scope(last, &status))
        {
            self.clear_secrets(cx);
            self.accounts = None;
            self.membership = None;
            self.methods = None;
        }
        if self
            .status
            .as_ref()
            .is_none_or(|last| last.service != status.service)
        {
            self.change_origin = None;
        }
        self.cooldown = None;
        if status.cooldown_seconds > 0 {
            let observation = status.observation.clone();
            let timer = cx
                .background_executor()
                .timer(Duration::from_secs(status.cooldown_seconds));
            self.cooldown = Some(cx.spawn(async move |view, cx| {
                timer.await;
                let _ = view.update(cx, |view, cx| {
                    if view
                        .status
                        .as_ref()
                        .is_some_and(|s| s.observation == observation)
                    {
                        view.refresh(cx);
                    }
                });
            }));
        }
        self.status = Some(status);
    }

    /// Loads what the web interface shows as soon as the state calls for it: the conflicts to review and the library setup's
    /// progress. Each is asked for once for the observed account; their own buttons ask again.
    fn follow_up(&mut self, cx: &mut Context<Self>) {
        let Some(s) = self.status.clone() else { return };
        if self.busy() || s.cooldown_seconds > 0 || s.login_pending {
            return;
        }
        if s.can_sync && s.conflicts > 0 && !self.reviews.conflicts_asked {
            self.reviews.conflicts_asked = true;
            self.run(s, SyncAction::Conflicts, cx);
        } else if lunport_service::desktop_core::sync_ui::migration_available(&s)
            && !self.reviews.progress_asked
        {
            self.reviews.progress_asked = true;
            self.run(s, SyncAction::MigrationStatus, cx);
        }
    }

    fn set_error(&mut self, error: impl Into<String>, local: bool) {
        self.error = Some(error.into());
        self.local_error = local;
    }

    fn run(&mut self, expected: Status, action: SyncAction, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        self.working = true;
        self.dirty = self.loading;
        let generation = self.review_generation;
        self.notice = None;
        self.error = None;
        let core = self.core.clone();
        let work = cx.background_executor().spawn(async move {
            let result = core.clone().run_sync_action(expected.clone(), action).await;
            let fresh = core.sync_status();
            (result, fresh, expected)
        });
        cx.spawn(async move |view, cx| {
            let (result, status, expected) = work.await;
            let sign_in = view.update(cx, |view, cx| {
                view.working = false;
                view.browser = None;
                let still_current = status.as_ref().is_ok_and(|s| same_scope(s, &expected));
                let waiting = view.sign_in_after_discovery.take();
                let mut sign_in = None;
                view.apply_status(status, cx);
                match result {
                    Ok(SyncResult::Notice(message)) => {
                        view.accounts = None;
                        view.membership = None;
                        view.reviews = Default::default();
                        view.notice = Some(message.into());
                    }
                    Ok(SyncResult::Methods {
                        service,
                        passkey,
                        oidc,
                    }) if still_current => {
                        if !passkey && !oidc {
                            view.set_error("No supported sign-in method is available.", true);
                        }
                        // The sign-in that waited for the methods goes on when the server offers its method.
                        if let Some((window, method)) = waiting
                            && match method {
                                LoginMethod::Passkey => passkey,
                                LoginMethod::Oidc => oidc,
                            }
                        {
                            sign_in = Some((window, expected.clone(), service.clone(), method));
                        }
                        view.methods = Some((service, passkey, oidc));
                    }
                    Ok(SyncResult::Account(list)) if still_current => view.accounts = Some(list),
                    Ok(SyncResult::Membership(list)) if still_current => {
                        view.membership = Some(list)
                    }
                    Ok(SyncResult::Conflicts(rows))
                        if still_current && view.review_generation == generation =>
                    {
                        view.reviews.conflicts = rows
                    }
                    Ok(SyncResult::Migration(review))
                        if still_current && view.review_generation == generation =>
                    {
                        view.reviews.migration = Some(review)
                    }
                    Err(error) => {
                        view.reviews = Default::default();
                        view.reviews.conflicts_asked = true;
                        view.reviews.progress_asked = true;
                        view.accounts = None;
                        view.membership = None;
                        view.set_error(error, false);
                    }
                    _ => {}
                }
                if view.dirty {
                    view.refresh(cx);
                } else if sign_in.is_none() {
                    view.follow_up(cx);
                }
                cx.notify();
                sign_in
            });
            if let Ok(Some((window, expected, service, method))) = sign_in {
                let _ = cx.update_window(window, |_, window, cx| {
                    let _ = view.update(cx, |view, cx| {
                        view.request_login(expected, service, Some(method), window, cx)
                    });
                });
            }
        })
        .detach();
        cx.notify();
    }

    fn confirm(
        &mut self,
        title: &str,
        detail: &str,
        accept: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
        action: impl FnOnce(&mut Self, &mut Context<Self>) + 'static,
    ) {
        if self.busy() {
            return;
        }
        self.confirming = true;
        let answer = window.prompt(
            PromptLevel::Warning,
            title,
            Some(detail),
            &["Cancel", accept],
            cx,
        );
        cx.spawn(async move |view, cx| {
            let accepted = answer.await.ok() == Some(1);
            let _ = view.update(cx, |view, cx| {
                view.confirming = false;
                if accepted {
                    action(view, cx);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn browser_action(
        &mut self,
        expected: Status,
        cx: &mut Context<Self>,
        action: impl FnOnce(Arc<BrowserOperation>) -> SyncAction,
    ) {
        match self.core.begin_browser_operation() {
            Ok(operation) => {
                self.browser = Some(operation.clone());
                self.run(expected, action(operation), cx);
            }
            Err(error) => {
                self.set_error(error, false);
                cx.notify();
            }
        }
    }

    fn request_login(
        &mut self,
        status: Status,
        service: String,
        method: Option<LoginMethod>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let detail = format!(
            "Open {} in your system browser and enable encrypted sync for this library, including saved passwords and managed SSH private keys, across approved devices?",
            service.escape_debug()
        );
        self.confirm(
            "Sign in and sync this library?",
            &detail,
            "Sign in and sync",
            window,
            cx,
            move |view, cx| {
                view.browser_action(status, cx, |operation| SyncAction::SignIn {
                    service,
                    method,
                    operation,
                });
            },
        );
    }

    fn submit_password(&mut self, status: Status, cx: &mut Context<Self>) {
        let Some((input, confirmation)) = self.passwords.take() else {
            return;
        };
        let password = input.read(cx).value();
        let error = if password.is_empty() || password.len() > 1024 {
            Some("Enter a sync password of at most 1024 bytes.")
        } else if status.automatic_phase == "password_setup" && password.chars().count() < 12 {
            Some("Use at least 12 characters for your sync unlock password.")
        } else if status.automatic_phase == "password_setup"
            && password != confirmation.read(cx).value()
        {
            Some("The passwords do not match.")
        } else {
            None
        };
        if let Some(error) = error {
            self.set_error(error, true);
            cx.notify();
        } else {
            self.run(status, SyncAction::password(password.to_string()), cx);
        }
    }

    /// Opens the dialog of saved workspaces and exports over the window.
    fn open_transfer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.transfer.is_some() {
            return;
        }
        let files = LibraryFiles::dialog(self.core.clone(), window, cx);
        let events = cx.subscribe(&files, |view, _, event: &TransferEvent, cx| {
            view.transfer = None;
            if matches!(event, TransferEvent::Import) {
                crate::connections::open_in_library(crate::connections::Open::LibraryFiles, cx);
            }
            cx.notify();
        });
        self.transfer = Some((files, events));
        cx.notify();
    }
}

impl Drop for SyncDocument {
    fn drop(&mut self) {
        if let Some(operation) = &self.browser {
            operation.cancel();
        }
    }
}

/// The one-line summary of sync, in the web interface's words.
fn summary(s: &Status) -> String {
    let fixed = |text: &str| text.to_owned();
    if s.login_pending {
        fixed("Waiting for browser sign-in…")
    } else if !s.available || !s.configured {
        fixed("Local library · Sync is optional")
    } else if s.connecting {
        fixed("Unlocking and connecting this device…")
    } else if s.phase == "revoked" {
        fixed("This device’s access was revoked")
    } else if s.replacement_pending {
        fixed("Device replacement needs attention")
    } else if s.needs_recovery {
        fixed("Reconnect this device to unlock sync")
    } else if s.needs_reconciliation {
        fixed("Restored history needs review")
    } else if !s.has_session || s.phase == "signed_out" {
        fixed("Sign in to resume sync")
    } else if s.phase == "rekey" {
        fixed("Finishing encryption key rotation…")
    } else if s.phase == "setup" || s.phase == "backup_required" {
        fixed("Create your sync password")
    } else if s.phase == "awaiting_approval" {
        fixed("Unlock your library to sync")
    } else if s.conflicts > 0 {
        format!(
            "{} sync {} review",
            s.conflicts,
            if s.conflicts == 1 { "conflict needs" } else { "conflicts need" }
        )
    } else if s.cooldown_seconds > 0 {
        fixed("Sync paused by server · Changes saved locally")
    } else if s.error.is_some() {
        fixed("Sync interrupted · Changes saved locally")
    } else if s.syncing || s.phase == "enrolled" {
        fixed("Syncing encrypted library…")
    } else if s.pending > 0 {
        format!("{} changes saved, waiting to sync", s.pending)
    } else if s.automatic_sync {
        fixed("Automatic encrypted sync")
    } else {
        fixed("Encrypted library connected")
    }
}

/// What the page says of each step of automatic sync.
fn phase_text(phase: &str) -> &'static str {
    match phase {
        "signed_out" => "Use your own server to sync hosts, Groups, tunnels, saved SSH passwords and all managed SSH keys.",
        "sign_in_required" => "Sign in again to resume automatic sync.",
        "password_setup" => "Set your sync unlock password once to protect your encrypted library.",
        "password_recovery" => "Reconnect this device with your sync password. Your existing local library is retained.",
        "password_unlock" => "Enter the sync unlock password you set on your first device.",
        "connecting" => "Unlocking and connecting this device…",
        "syncing" => "Preparing and syncing your encrypted library…",
        "ready" => "Your encrypted library syncs automatically.",
        _ => "Sync needs your attention.",
    }
}

/// What a sync failure means for the person, in place of the failure's own words.
fn sync_problem(message: &str) -> &'static str {
    let value = message.to_lowercase();
    let has = |part: &str| value.contains(part);
    if has("synchronization capacity was reached") {
        "The server’s sync capacity has been reached. Your local data has been retained."
    } else if has("cooldown") || has("429") {
        "The server has paused requests. Your changes are saved locally; sync will resume after the waiting period."
    } else if has("account changed") || has("different account") || has("account mismatch") {
        "The account selection changed. Refresh the account or sign in with this library’s account. Use a separate library for a different account."
    } else if has("retained central content epoch") || has("saved key rotation or recovery needs") {
        "Some retained encrypted history needs its original device credentials. Original files are retained. Export local host and Group settings before rebuilding that history."
    } else if has("password") && (has("incorrect") || has("invalid") || has("unlock")) {
        "Could not unlock the library. Check the sync password created on your first device."
    } else if has("sign in") || has("sign-in") || has("unauthorized") || has("expired") {
        "Sign in again to renew access. Local changes are retained."
    } else if has("protocol") || has("unsupported") || has("incompatible") {
        "The app could not verify the server’s sync data. Check that the app and server are up to date, then refresh the account."
    } else {
        "Could not complete sync. Your local library is retained. Check the connection and server, then retry."
    }
}

/// Whether the device needs attention before it can sync: recovery, a replacement, restored history, revoked access or a key
/// rotation.
fn attention(s: &Status) -> bool {
    s.needs_recovery
        || s.replacement_pending
        || s.needs_reconciliation
        || s.phase == "revoked"
        || s.phase == "rekey"
}

/// A heading inside the account card.
fn subheading(label: impl Into<SharedString>) -> gpui::Div {
    div().font_weight(FontWeight::MEDIUM).child(label.into())
}

impl Render for SyncDocument {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let header = ui::page_header(
            "Sync",
            None,
            Some("Sync is optional. Manage hosts, keys, Groups and tunnel rules locally without an account. Sign in only when you want to connect your devices.".into()),
            None,
            cx,
        );
        let body: AnyElement = match self.status.clone() {
            None => {
                let failed = self.error.is_some();
                let notice = ui::notice(cx)
                    .gap(rems(0.75))
                    .child(if failed {
                        "Could not load sync status. Your local library is still available."
                    } else {
                        "Checking account and sync status…"
                    })
                    .when(failed, |notice| {
                        notice.child(
                            ui::button("sync-retry", None, "Retry loading sync status")
                                .outline()
                                .disabled(self.loading)
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.error = None;
                                    view.refresh(cx);
                                })),
                        )
                    });
                notice.w(rems(48.)).max_w_full().into_any_element()
            }
            Some(s) if !s.available => text(
                "Central account sync is unavailable in this build. Your local library remains available without signing in.",
                true,
                cx,
            )
            .into_any_element(),
            Some(s) => self.account_card(&s, window, cx).into_any_element(),
        };
        let transfer = self.transfer.as_ref().map(|(files, _)| files.clone());
        let page = workflow_page("sync-document", [header.into_any_element(), body]);
        #[cfg(debug_assertions)]
        let page = match &self.preview {
            Some(preview) => page.track_scroll(&preview.scroll),
            None => page,
        };
        page.track_focus(&self.focus)
            .children(transfer)
    }
}

impl SyncDocument {
    /// The card of the account and this device: its state, what it needs next, and its settings.
    fn account_card(&mut self, s: &Status, window: &mut Window, cx: &mut Context<Self>) -> gpui::Div {
        let theme = cx.theme();
        let (primary, muted) = (theme.primary, theme.muted_foreground);
        let phase = s.automatic_phase;
        let attention = attention(s);
        let recovering = phase == "password_recovery" || (phase == "connecting" && attention);
        let setup = phase == "password_setup";
        let unlock = phase == "password_unlock" || phase == "password_recovery";
        let icon = if setup || unlock {
            "lock-keyhole"
        } else if phase == "ready" {
            "cloud-check"
        } else if phase == "connecting" || phase == "syncing" {
            "loader-circle"
        } else {
            "cloud"
        };
        let heading = if recovering {
            if phase == "connecting" { "Reconnecting this device" } else { "Reconnect this device" }
        } else if setup {
            "Create your sync password"
        } else if unlock {
            "Unlock your library"
        } else if phase == "ready" {
            "Automatic sync"
        } else {
            "Sync across your devices"
        };
        let line = if s.login_pending || attention || phase == "ready" {
            summary(s)
        } else {
            phase_text(phase).to_owned()
        };
        let top = div()
            .flex()
            .items_start()
            .gap(rems(0.75))
            .child(
                div()
                    .flex_none()
                    .p(rems(0.625))
                    .rounded(rems(0.7))
                    .bg(ui::mix(primary, gpui::transparent_black(), 0.1))
                    .child(ui::icon(icon).size(rems(1.25)).text_color(primary)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .text_size(rems(0.95))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(heading),
                    )
                    .child(div().mt(rems(0.25)).child(text(line, true, cx)))
                    .children(s.service.as_ref().map(|service| {
                        div().mt(rems(0.25)).child(small(service.escape_debug().to_string(), cx))
                    })),
            );
        // As wide as the web interface's card, and narrower only in a narrower window. A width of its own, rather than one
        // taken from the column, lets its text wrap at the width it is drawn at.
        let mut card = layout::card(cx)
            .w(rems(48.))
            .max_w_full()
            .gap(rems(1.25))
            .child(top);
        if !s.configured {
            card = card.child(ui::field(
                "Account service",
                ui::field_size(Input::new(&self.service)).disabled(self.busy() || s.login_pending),
            ));
        }
        if let Some(account) = &s.account_id {
            let short: String = account.chars().take(12).collect();
            card = card.child(small(format!("Account {short}… · This device"), cx));
        }
        if attention {
            card = card.child(self.attention_box(s, recovering, cx));
        }
        card = self.review_controls(card, s, cx);
        if phase == "ready" && s.conflicts == 0 {
            card = card.child(text(
                if s.pending > 0 {
                    format!("{} changes waiting to sync.", s.pending)
                } else {
                    "Hosts, Groups, tunnels, saved SSH passwords and managed SSH keys sync across your devices.".into()
                },
                true,
                cx,
            ));
        }
        if !s.configured {
            card = card.child(text("Create an account in your browser using an email as its name and a Passkey. Email verification and email recovery are not used.", true, cx));
        }
        if s.service.is_none() {
            card = card.child(text("Deploy your own sync server with Cloudflare Workers or Docker, then enter its HTTPS URL. Local mode works without an account.", true, cx));
        }
        card = self.password_form(card, s, window, cx);
        if s.cooldown_seconds > 0 {
            card = card.child(boxed(0.5, cx).text_size(rems(0.875)).child(format!(
                "Server cooldown: retry in {} seconds. Local changes are retained; automatic sync will resume.",
                s.cooldown_seconds
            )));
        }
        let problem = self.error.clone().or_else(|| s.error.clone());
        if let Some(problem) = problem {
            if self.local_error && self.error.is_some() {
                card = card.child(layout::task_error(problem, cx));
            } else {
                let open = self.details_open;
                let view = cx.weak_entity();
                card = card.child(
                    div()
                        .flex()
                        .flex_col()
                        .items_start()
                        .gap(rems(0.5))
                        .child(sync_problem(&problem))
                        .child(disclosure("sync-details", "Technical details", open, 0.75, move |_, cx| {
                            let _ = view.update(cx, |view, cx| {
                                view.details_open = !view.details_open;
                                cx.notify();
                            });
                        }, cx))
                        .when(open, |problem_box| {
                            problem_box.child(
                                div()
                                    .max_h(rems(8.))
                                    .font_family(ui::mono(cx))
                                    .text_size(rems(0.75))
                                    .text_color(muted)
                                    .child(problem.escape_debug().to_string()),
                            )
                        }),
                );
            }
        }
        if let Some(message) = &self.notice {
            card = card.child(text(message.clone(), false, cx));
        }
        card = card.child(self.actions(s, cx));
        if !s.has_session && !s.configured && self.browser.is_none() && !s.login_pending {
            card = card.child(text("Signing in enables automatic sync for this library, saved SSH passwords and all managed SSH private keys.", true, cx));
        }
        card.child(self.settings(s, window, cx))
    }

    /// What the device needs before it can sync again, with the export of what it keeps.
    fn attention_box(&self, s: &Status, recovering: bool, cx: &mut Context<Self>) -> gpui::Div {
        let net = self.busy() || s.cooldown_seconds > 0;
        let words = if recovering {
            if s.automatic_phase == "connecting" {
                "Verifying your encrypted library. Keep Lunport open; your local data and unsynced changes are retained."
            } else {
                "Enter your sync password to reconnect this library. Hosts, Groups, SSH keys and unsynced changes are retained."
            }
        } else if s.phase == "revoked" {
            "This device no longer has access to the encrypted library. Its saved local data has been retained."
        } else if s.replacement_pending {
            "An older device recovery is incomplete. Its original files and progress are retained. If its original credentials are unavailable, export host and Group settings before rebuilding the library."
        } else if s.needs_recovery {
            "Lunport cannot use this device’s saved credentials. Your local data is retained. Sign in to the same account and enter your sync password to reconnect here. Hosts, Groups, SSH keys and unsynced changes stay in this library."
        } else if s.needs_reconciliation {
            "Review the restored local history before merging it into the encrypted library."
        } else {
            "A device access change requires encryption key rotation. Keep an authorized device online and refresh to finish."
        };
        let rekey = s.phase == "rekey";
        let expected = s.clone();
        boxed(0.5, cx)
            .items_start()
            .gap(rems(0.75))
            .child(text(words, false, cx))
            .when(rekey, |area| {
                area.child(
                    ui::button("finish-rotation", None, "Refresh and finish rotation")
                        .outline()
                        .disabled(net)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.run(expected.clone(), SyncAction::RefreshAccount, cx)
                        })),
                )
            })
            .child(
                ui::button("export-retained", None, "Export retained host and Group settings…")
                    .ghost()
                    .disabled(self.busy())
                    .on_click(cx.listener(|view, _, window, cx| view.open_transfer(window, cx))),
            )
    }

    /// The card's buttons: sign in, sync, sign out.
    fn actions(&self, s: &Status, cx: &mut Context<Self>) -> gpui::Div {
        let busy = self.busy();
        let net = busy || s.cooldown_seconds > 0 || s.login_pending;
        let mut row = div().flex().flex_wrap().gap(rems(0.5));
        if let Some(operation) = self.browser.clone() {
            return row.child(
                ui::button("cancel-login", None, "Cancel sign-in")
                    .outline()
                    .on_click(move |_, _, _| operation.cancel()),
            );
        }
        let phase = s.automatic_phase;
        let attention = attention(s);
        let changed = self.server_changed(s, cx);
        let origin = self.origin(s, cx);
        if (!s.has_session && !s.account_authenticated)
            || (attention && !s.account_authenticated)
            || phase == "signed_out"
            || phase == "sign_in_required"
        {
            let expected = s.clone();
            let configured = s.configured;
            row = row.child(
                ui::button(
                    "sign-in",
                    None,
                    if configured { "Sign in again" } else { "Sign in and sync with Passkey" },
                )
                .primary()
                .disabled(net || changed || origin.is_empty())
                .on_click(cx.listener(move |view, _, window, cx| {
                    if configured {
                        let service = view.origin(&expected, cx);
                        view.request_login(expected.clone(), service, None, window, cx);
                    } else {
                        view.sign_in(expected.clone(), LoginMethod::Passkey, window, cx);
                    }
                })),
            );
        }
        if s.has_session && !attention && (phase == "ready" || self.error.is_some() || s.error.is_some()) {
            let expected = s.clone();
            let clean = phase == "ready" && self.error.is_none() && s.error.is_none();
            row = row.child(
                ui::button("sync-now", None, if clean { "Sync now" } else { "Retry sync" })
                    .outline()
                    .disabled(net || s.syncing)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.run(expected.clone(), SyncAction::SyncNow, cx)
                    })),
            );
        }
        if s.has_session && !s.automatic_sync {
            let expected = s.clone();
            row = row.child(
                ui::button("enable-automatic", None, "Enable automatic sync…")
                    .outline()
                    .disabled(net)
                    .on_click(cx.listener(move |view, _, window, cx| {
                        let expected = expected.clone();
                        view.confirm(
                            "Enable automatic encrypted sync?",
                            "Sync this library, including saved passwords and managed SSH private keys, to your approved devices.",
                            "Enable sync",
                            window,
                            cx,
                            move |view, cx| view.run(expected, SyncAction::EnableAutomatic, cx),
                        );
                    })),
            );
        }
        if s.configured && s.phase != "signed_out" {
            let expected = s.clone();
            row = row.child(
                ui::button("sign-out", None, "Sign out")
                    .outline()
                    .disabled(busy || s.login_pending)
                    .on_click(cx.listener(move |view, _, window, cx| {
                        let expected = expected.clone();
                        view.confirm(
                            "Sign out of this library?",
                            "Automatic sync will stop on this device. Its local library and encrypted edits are retained.",
                            "Sign out",
                            window,
                            cx,
                            move |view, cx| view.run(expected, SyncAction::SignOut, cx),
                        );
                    })),
            );
        }
        row
    }

    /// The disclosure of the account and device settings.
    fn settings(&mut self, s: &Status, window: &mut Window, cx: &mut Context<Self>) -> gpui::Div {
        let open = self.settings_open;
        let view = cx.weak_entity();
        let expected = s.clone();
        let mut area = div().flex().flex_col().items_start().gap(rems(0.75)).child(disclosure(
            "sync-settings",
            "Account and device settings",
            open,
            0.875,
            move |_, cx| {
                let expected = expected.clone();
                let _ = view.update(cx, |view, cx| view.toggle_settings(expected, cx));
            },
            cx,
        ));
        if !open {
            return area;
        }
        area = self.server_settings(area, s, window, cx);
        if let Some(account) = &s.account_id {
            area = area.child(small(format!("Account ID: {account}"), cx));
        }
        if let Some(device) = &s.device_id {
            area = area.child(small(format!("Device ID: {device}"), cx));
        }
        area = self.separate_controls(area, s, cx);
        let net = self.busy() || s.cooldown_seconds > 0 || s.login_pending;
        let origin = self.origin(s, cx);
        let provider = self
            .methods
            .as_ref()
            .is_some_and(|(known, _, oidc)| *oidc && *known == origin);
        if !s.configured && self.browser.is_none() && provider {
            let expected = s.clone();
            area = area.child(
                ui::button("sign-in-provider", None, "Use external sign-in provider")
                    .outline()
                    .disabled(net || origin.is_empty())
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.sign_in(expected.clone(), LoginMethod::Oidc, window, cx)
                    })),
            );
        }
        if s.has_session || s.account_authenticated {
            let expected = s.clone();
            area = area.child(
                ui::button("refresh-account", None, "Refresh account")
                    .outline()
                    .disabled(net)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.run(expected.clone(), SyncAction::RefreshAccount, cx)
                    })),
            );
        }
        area = self.device_controls(area, s, net, cx);
        area.child(
            ui::button("saved-workspaces", None, "Saved workspaces and exports…")
                .outline()
                .disabled(self.busy())
                .on_click(cx.listener(|view, _, window, cx| view.open_transfer(window, cx))),
        )
    }

    fn toggle_settings(&mut self, s: Status, cx: &mut Context<Self>) {
        self.settings_open = !self.settings_open;
        // The account's devices are read when the settings open, as the web interface reads them.
        if self.settings_open
            && s.account_authenticated
            && self.accounts.is_none()
            && s.cooldown_seconds == 0
            && !s.login_pending
        {
            self.run(s, SyncAction::AccountDevices, cx);
        }
        cx.notify();
    }
}
