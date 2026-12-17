//! Foreground account management, laid out as the web interface's Sync page. Opening the page reads only local status.
use crate::i18n::{message, tr};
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
    AnimationExt, AnyElement, AnyWindowHandle, App, Context, Entity, FocusHandle, FontWeight, PromptLevel,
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
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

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
    /// The next read of the status when no event arrives first, as the web interface polls: often while something changes,
    /// once a minute otherwise, and no later than the end of a server cooldown.
    poll: Option<gpui::Task<()>>,
    /// When the server's cooldown ends, and the timer that counts its seconds down on the page.
    cooldown_deadline: Option<Instant>,
    cooldown_ticker: Option<gpui::Task<()>>,
    /// Whether the latest status read failed, independent of any account action.
    refresh_failed: bool,
    /// What each device list last said on its own: why it could not be read, or how a revocation went.
    account_error: Option<String>,
    account_notice: Option<(String, bool)>,
    member_error: Option<String>,
    member_notice: Option<(String, bool)>,
    /// When each device list was read, so that one older than the web interface keeps it is read again when it is opened.
    accounts_read: Option<Instant>,
    membership_read: Option<Instant>,
    /// The server address typed for a new account whose sign-in methods were asked for, and whether that failed.
    discovery: Option<(String, bool)>,
    discovery_task: Option<gpui::Task<()>>,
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
        cx.subscribe(&service, |view, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                view.discover_later(cx);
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
            poll: None,
            cooldown_deadline: None,
            cooldown_ticker: None,
            refresh_failed: false,
            account_error: None,
            account_notice: None,
            member_error: None,
            member_notice: None,
            accounts_read: None,
            membership_read: None,
            discovery: None,
            discovery_task: None,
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
    pub(super) fn status_for_footer(&self) -> Option<(Option<Status>, bool)> {
        // A made-up account cannot back the footer's Sync now action.
        #[cfg(debug_assertions)]
        if self.preview.is_some() && self.status.is_some() {
            return None;
        }
        let failed = self.refresh_failed && (self.status.is_some() || !self.loading);
        (self.status.is_some() || self.refresh_failed).then(|| (self.status.clone(), failed))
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
        cx.notify();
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
            Err(_) => {
                self.refresh_failed = true;
                if self.status.is_none() {
                    self.clear_secrets(cx);
                    self.forget_devices();
                    self.methods = None;
                    self.change_origin = None;
                }
                self.schedule_poll(cx);
                return;
            }
        };
        self.refresh_failed = false;
        if self
            .status
            .as_ref()
            .is_none_or(|last| !same_scope(last, &status))
        {
            self.clear_secrets(cx);
            self.forget_devices();
            self.methods = None;
        }
        if self
            .status
            .as_ref()
            .is_none_or(|last| last.service != status.service)
        {
            self.change_origin = None;
        }
        if status.configured {
            self.discovery = None;
            self.discovery_task = None;
        }
        self.status = Some(status);
        self.start_cooldown(cx);
        self.schedule_poll(cx);
    }

    /// Forgets both device lists and what they said, so that they are read again for the account now observed.
    fn forget_devices(&mut self) {
        self.accounts = None;
        self.membership = None;
        self.accounts_read = None;
        self.membership_read = None;
        self.account_error = None;
        self.account_notice = None;
        self.member_error = None;
        self.member_notice = None;
    }

    /// Counts the server's cooldown down each second, from the moment it ends rather than from the seconds it had left when it
    /// was read, so the page shows what is left as the web interface does.
    fn start_cooldown(&mut self, cx: &mut Context<Self>) {
        self.cooldown_ticker = None;
        self.cooldown_deadline = None;
        let Some(s) = self.status.as_ref() else { return };
        let left = match s.cooldown_until_ms {
            Some(until) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() as u64);
                Duration::from_millis(until.saturating_sub(now))
            }
            None => Duration::from_secs(s.cooldown_seconds),
        };
        if left.is_zero() {
            return;
        }
        self.cooldown_deadline = Some(Instant::now() + left);
        self.cooldown_ticker = Some(cx.spawn(async move |view, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let running = view.update(cx, |view, cx| {
                    let left = view.cooldown_left();
                    if let Some(status) = view.status.as_mut() {
                        status.cooldown_seconds = left;
                    }
                    cx.notify();
                    left > 0
                });
                if !matches!(running, Ok(true)) {
                    break;
                }
            }
        }));
    }

    /// The whole seconds left in the server's cooldown, rounded up as the web interface rounds them.
    fn cooldown_left(&self) -> u64 {
        self.cooldown_deadline.map_or(0, |deadline| {
            let left = deadline.saturating_duration_since(Instant::now());
            left.as_millis().div_ceil(1000) as u64
        })
    }

    /// Reads the status again after the web interface's fallback interval, in case no event tells the page it changed. Events
    /// always reach this page, so a library without an account that is not in the middle of anything is not read again.
    fn schedule_poll(&mut self, cx: &mut Context<Self>) {
        self.poll = None;
        #[cfg(debug_assertions)]
        if self.preview.is_some() {
            return;
        }
        let wait = match self.status.as_ref() {
            Some(s) if !s.available => return,
            Some(s) => {
                let changing = s.login_pending
                    || s.connecting
                    || s.syncing
                    || s.automatic_phase == "syncing";
                if !s.configured && !changing {
                    return;
                }
                let fallback = Duration::from_secs(if changing { 5 } else { 60 });
                let cooldown = self
                    .cooldown_deadline
                    .map(|deadline| deadline.saturating_duration_since(Instant::now()))
                    .unwrap_or_default();
                if cooldown.is_zero() { fallback } else { fallback.min(cooldown) }
            }
            None => Duration::from_secs(60),
        };
        let observation = self.status.as_ref().map(|s| s.observation.clone());
        let timer = cx.background_executor().timer(wait);
        self.poll = Some(cx.spawn(async move |view, cx| {
            timer.await;
            let _ = view.update(cx, |view, cx| {
                if view.status.as_ref().map(|s| &s.observation) == observation.as_ref() {
                    view.refresh(cx);
                }
            });
        }));
    }

    /// Asks the server typed for a new account which sign-in methods it offers, half a second after the typing stops and only
    /// for a complete HTTPS origin, as the web interface does. It runs beside the page's own work, which it does not block.
    fn discover_later(&mut self, cx: &mut Context<Self>) {
        #[cfg(debug_assertions)]
        if self.preview.is_some() {
            return;
        }
        self.discovery = None;
        self.discovery_task = None;
        let Some(status) = self.status.clone().filter(|s| !s.configured) else {
            return;
        };
        let origin = self.origin(&status, cx);
        if !lunport_service::desktop_core::sync_ui::service_origin(&origin) {
            return;
        }
        let core = self.core.clone();
        self.discovery_task = Some(cx.spawn(async move |view, cx| {
            cx.background_executor().timer(Duration::from_millis(500)).await;
            let asked = origin.clone();
            let Ok(work) = view.update(cx, |view, cx| {
                view.discovery = Some((asked.clone(), false));
                cx.notify();
                cx.background_executor().spawn(async move {
                    core.run_sync_action(status, SyncAction::Discover(asked)).await
                })
            }) else {
                return;
            };
            let result = work.await;
            let _ = view.update(cx, |view, cx| {
                let current = view.status.clone().is_some_and(|s| view.origin(&s, cx) == origin);
                if !current {
                    return;
                }
                match result {
                    Ok(SyncResult::Methods { service, passkey, oidc }) => {
                        view.methods = Some((service, passkey, oidc));
                        view.discovery = Some((origin, false));
                    }
                    _ => view.discovery = Some((origin, true)),
                }
                cx.notify();
            });
        }));
    }

    /// Loads what the web interface shows as soon as the state calls for it: the conflicts to review, the library setup's
    /// progress, and the device lists whose disclosures are open. Each is asked for once for the observed account, and again
    /// when the account changes or an action makes it stale; their own buttons ask again.
    fn follow_up(&mut self, cx: &mut Context<Self>) {
        // The preview's account is made up: the core has nothing to answer for it.
        #[cfg(debug_assertions)]
        if self.preview.is_some() {
            return;
        }
        let Some(s) = self.status.clone() else { return };
        // The web interface drops its list of conflicts when none is left, and reads it afresh when one appears again.
        if s.conflicts == 0 {
            self.reviews.conflicts_asked = false;
            self.reviews.conflicts_failed = false;
        }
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
        } else if self.settings_open
            && s.account_authenticated
            && self.accounts.is_none()
            && self.account_error.is_none()
        {
            self.run(s, SyncAction::AccountDevices, cx);
        } else if self.settings_open
            && self.membership_open
            && s.has_session
            && s.root_fingerprint.is_some()
            && self.membership.is_none()
            && self.member_error.is_none()
        {
            self.run(s, SyncAction::MembershipDevices, cx);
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
        let kind = Kind::of(&action);
        self.notice = None;
        self.error = None;
        match kind {
            Kind::Accounts | Kind::RevokeAccount => {
                self.account_error = None;
                self.account_notice = None;
            }
            Kind::Members | Kind::RevokeMember => {
                self.member_error = None;
                self.member_notice = None;
            }
            Kind::Conflicts => self.reviews.conflicts_failed = false,
            Kind::Other => {}
        }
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
                    // A revocation is reported in its own list, in the web interface's words, and the list is read again.
                    Ok(SyncResult::Notice(message))
                        if matches!(kind, Kind::RevokeAccount | Kind::RevokeMember) =>
                    {
                        let account = kind == Kind::RevokeAccount;
                        let shown = revoke_notice(message, account).to_owned();
                        view.forget_devices();
                        if account {
                            view.account_notice = Some((shown, false));
                        } else {
                            view.member_notice = Some((shown, false));
                        }
                    }
                    Ok(SyncResult::Notice(message)) => {
                        view.forget_devices();
                        view.reviews = Default::default();
                        view.notice = Some(message.into());
                    }
                    Ok(SyncResult::Methods {
                        service,
                        passkey,
                        oidc,
                    }) if still_current => {
                        if !passkey && !oidc {
                            view.set_error(tr("No supported sign-in method is available."), true);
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
                    Ok(SyncResult::Account(list)) if still_current => {
                        view.accounts = Some(list);
                        view.accounts_read = Some(Instant::now());
                    }
                    Ok(SyncResult::Membership(list)) if still_current => {
                        view.membership = Some(list);
                        view.membership_read = Some(Instant::now());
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
                    // A list that cannot be read says so in its own place, in the web interface's words, and the page goes on.
                    Err(_) if kind == Kind::Accounts => {
                        view.account_error = Some(tr("Could not verify account device access. Sign in again or refresh the device list.").into());
                    }
                    Err(_) if kind == Kind::Members => {
                        view.member_error = Some(tr("Could not verify the current device list. Refresh your account and try again.").into());
                    }
                    Err(_) if kind == Kind::Conflicts => {
                        view.reviews.conflicts.clear();
                        view.reviews.conflicts_failed = true;
                    }
                    Err(error) if kind == Kind::RevokeAccount => {
                        view.account_notice = Some((error.escape_debug().to_string(), true));
                    }
                    Err(error) if kind == Kind::RevokeMember => {
                        view.member_notice = Some((error.escape_debug().to_string(), true));
                    }
                    Err(error) => {
                        view.reviews = Default::default();
                        view.reviews.conflicts_asked = true;
                        view.reviews.progress_asked = true;
                        view.forget_devices();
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
            &[tr("Cancel"), accept],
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
        let detail = message("Open {0} in your system browser and enable encrypted sync for this library, including saved passwords and managed SSH private keys, across approved devices?", &[&service.escape_debug()]);
        self.confirm(
            tr("Sign in and sync this library?"),
            &detail,
            tr("Sign in and sync"),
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
            Some(tr("Enter a sync password of at most 1024 bytes."))
        } else if status.automatic_phase == "password_setup" && password.chars().count() < 12 {
            Some(tr("Use at least 12 characters for your sync unlock password."))
        } else if status.automatic_phase == "password_setup"
            && password != confirmation.read(cx).value()
        {
            Some(tr("The passwords do not match."))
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

/// What an action reads or changes, for the part of the page that reports how it went.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Conflicts,
    Accounts,
    Members,
    RevokeAccount,
    RevokeMember,
    Other,
}

impl Kind {
    fn of(action: &SyncAction) -> Self {
        match action {
            SyncAction::Conflicts => Self::Conflicts,
            SyncAction::AccountDevices => Self::Accounts,
            SyncAction::MembershipDevices => Self::Members,
            SyncAction::RevokeAccount(..) => Self::RevokeAccount,
            SyncAction::RevokeMembership(_) => Self::RevokeMember,
            _ => Self::Other,
        }
    }
}

/// How a revocation went, in the words each of the web interface's device lists uses.
fn revoke_notice(message: &str, account: bool) -> &'static str {
    if message.starts_with("Revocation is pending") {
        if account {
            tr("Revocation is pending. Retry to finish blocking cloud access.")
        } else {
            tr("Revocation is pending. Keep this device signed in and retry to finish blocking cloud access.")
        }
    } else if message.contains("rotation") {
        tr("Cloud access revoked. Encryption key rotation is still pending.")
    } else {
        tr("Cloud access revoked.")
    }
}

/// The one-line summary of sync and what the status bar offers with it, in the web interface's words.
pub(crate) fn summary(s: &Status) -> (String, &'static str) {
    let fixed = |text: &str, action| (text.to_owned(), action);
    if s.login_pending {
        fixed(tr("Waiting for browser sign-in…"), tr("Open sync"))
    } else if !s.available || !s.configured {
        fixed(tr("Local library · Sync is optional"), "Set up sync")
    } else if s.connecting {
        fixed(tr("Unlocking and connecting this device…"), tr("Open sync"))
    } else if s.phase == "revoked" {
        fixed(tr("This device’s access was revoked"), tr("Review device access"))
    } else if s.replacement_pending {
        fixed(tr("Device replacement needs attention"), tr("Review recovery"))
    } else if s.needs_recovery {
        fixed(tr("Reconnect this device to unlock sync"), tr("Review recovery"))
    } else if s.needs_reconciliation {
        fixed(tr("Restored history needs review"), tr("Review history"))
    } else if matches!(s.automatic_phase, "signed_out" | "sign_in_required")
        || (s.phase == "rekey" && !s.has_session)
    {
        match s.pending {
            0 => fixed(tr("Sign in to resume sync"), tr("Sign in")),
            waiting => (message("Sign in to sync {0}", &[&changes(waiting)]), tr("Sign in")),
        }
    } else if s.automatic_phase == "offline" {
        match s.pending {
            0 => fixed(tr("Offline · Changes are saved on this device"), "Sync now"),
            waiting => (message("Offline · {0} waiting to sync", &[&changes(waiting)]), "Sync now"),
        }
    } else if s.phase == "rekey" {
        fixed(tr("Finishing encryption key rotation…"), tr("Review sync"))
    } else if s.phase == "setup" || s.phase == "backup_required" {
        fixed(tr("Create your sync password"), tr("Set password"))
    } else if s.phase == "awaiting_approval" {
        fixed(tr("Unlock your library to sync"), tr("Unlock"))
    } else if s.conflicts > 0 {
        (
            message(if s.conflicts == 1 { "{0} sync conflict needs review" } else { "{0} sync conflicts need review" }, &[&s.conflicts]),
            tr("Review conflicts"),
        )
    } else if s.cooldown_seconds > 0 {
        fixed(tr("Sync paused by server · Changes saved locally"), tr("View waiting time"))
    } else if s.error.is_some() {
        fixed(tr("Sync interrupted · Changes saved locally"), tr("Review sync"))
    } else if !s.notices.is_empty() {
        let count = s.notices.len();
        (message(if count == 1 { "{0} sync note to read" } else { "{0} sync notes to read" }, &[&count]), tr("Read"))
    } else if s.syncing || s.phase == "enrolled" {
        fixed(tr("Syncing encrypted library…"), tr("Open sync"))
    } else if s.pending > 0 {
        (message("{0} changes saved, waiting to sync", &[&s.pending]), "Sync now")
    } else if s.automatic_sync {
        fixed(tr("Automatic encrypted sync"), "Sync now")
    } else {
        fixed(tr("Encrypted library connected"), "Sync now")
    }
}

fn changes(count: usize) -> String {
    message(if count == 1 { "{0} change" } else { "{0} changes" }, &[&count])
}

/// How the page offers to sign in again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignIn {
    /// Nothing else lets this library sync.
    Needed,
    /// The next round needs none, as far as is known.
    Aside,
}

fn sign_in_offer(s: &Status) -> Option<SignIn> {
    // Between two rounds such a library holds no session, and the next round takes care of that by itself.
    let unattended = matches!(s.automatic_phase, "ready" | "syncing" | "offline");
    if matches!(s.automatic_phase, "signed_out" | "sign_in_required")
        || (!s.account_authenticated && (attention(s) || (!s.has_session && !unattended)))
    {
        Some(SignIn::Needed)
    } else {
        (s.automatic_phase == "offline" && !s.has_session).then_some(SignIn::Aside)
    }
}

/// Whether the page offers to run a round now. `failed` is whether the page's own last action went wrong.
fn round_offer(s: &Status, failed: bool) -> bool {
    let interrupted = failed || s.error.is_some();
    !attention(s)
        && (matches!(s.automatic_phase, "ready" | "offline")
            || (interrupted && (s.has_session || s.automatic_phase == "syncing")))
}

/// What the page says of each step of automatic sync. `configured` is whether this library belongs to an account, which a
/// signed-out library still does.
fn phase_text(phase: &str, configured: bool) -> &'static str {
    match phase {
        "signed_out" if configured => tr("Automatic sync is off on this device. You can keep editing: changes are saved here and sync after you sign in again. Synced SSH and database passwords can’t be used here until then."),
        "signed_out" => tr("Use your own server to sync hosts, Groups, tunnels, saved SSH passwords and all managed SSH keys."),
        "sign_in_required" => tr("Sign in again to resume automatic sync. You can keep editing: changes are saved on this device until then."),
        "offline" => tr("The sync server can’t be reached. You can keep editing: changes are saved on this device and sync by themselves once it can be reached again."),
        "password_setup" => tr("Set your sync unlock password once to protect your encrypted library."),
        "password_recovery" => tr("Reconnect this device with your sync password. Your existing local library is retained."),
        "password_unlock" => tr("Enter the sync unlock password you set on your first device."),
        "connecting" => tr("Unlocking and connecting this device…"),
        "syncing" => tr("Preparing and syncing your encrypted library…"),
        "ready" => tr("Your encrypted library syncs automatically."),
        _ => tr("Sync needs your attention."),
    }
}

/// What a sync failure means for the person, in place of the failure's own words.
fn sync_problem(message: &str) -> &'static str {
    let value = message.to_lowercase();
    let has = |part: &str| value.contains(part);
    if has("synchronization capacity was reached") {
        tr("The server’s sync capacity has been reached. Your local data has been retained.")
    } else if has("cooldown") || has("429") {
        tr("The server has paused requests. Your changes are saved locally; sync will resume after the waiting period.")
    } else if has("account changed") || has("different account") || has("account mismatch") {
        tr("The account selection changed. Refresh the account or sign in with this library’s account. Use a separate library for a different account.")
    } else if has("retained central content epoch") || has("saved key rotation or recovery needs") {
        tr("Some retained encrypted history needs its original device credentials. Original files are retained. Export local host and Group settings before rebuilding that history.")
    } else if has("password") && (has("incorrect") || has("invalid") || has("unlock")) {
        tr("Could not unlock the library. Check the sync password created on your first device.")
    } else if has("sign in") || has("sign-in") || has("unauthorized") || has("expired") {
        tr("Sign in again to renew access. Local changes are retained.")
    } else if has("protocol") || has("unsupported") || has("incompatible") {
        tr("The app could not verify the server’s sync data. Check that the app and server are up to date, then refresh the account.")
    } else {
        tr("Could not complete sync. Your local library is retained. Check the connection and server, then retry.")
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

/// Whether a device list read at `read` is older than the web interface keeps one before reading it again.
fn stale(read: Option<Instant>) -> bool {
    read.is_some_and(|read| read.elapsed() > Duration::from_secs(30))
}

/// A heading inside the account card.
fn subheading(label: impl Into<SharedString>) -> gpui::Div {
    div().font_weight(FontWeight::MEDIUM).child(label.into())
}

impl Render for SyncDocument {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let header = ui::page_header(
            tr("Sync"),
            None,
            Some(tr("Sync is optional. Manage hosts, keys, Groups and tunnel rules locally without an account. Sign in only when you want to connect your devices.").into()),
            None,
            cx,
        );
        let body: AnyElement = match self.status.clone() {
            None => {
                let failed = self.refresh_failed && !self.loading;
                let notice = ui::notice(cx)
                    .gap(rems(0.75))
                    .child(if failed {
                        tr("Could not load sync status. Your local library is still available.")
                    } else {
                        tr("Checking account and sync status…")
                    })
                    .when(failed, |notice| {
                        notice.child(
                            ui::button("sync-retry", None, tr("Retry loading sync status"))
                                .outline()
                                .on_click(cx.listener(|view, _, _, cx| view.refresh(cx))),
                        )
                    });
                notice.w(rems(48.)).max_w_full().into_any_element()
            }
            Some(s) if !s.available => text(
                tr("Central account sync is unavailable in this build. Your local library remains available without signing in."),
                true,
                cx,
            )
            .into_any_element(),
            Some(s) => self.account_card(&s, window, cx).into_any_element(),
        };
        // A failed read over a status already shown says so above the card, which keeps showing what was read before.
        let stale = (self.refresh_failed && self.status.as_ref().is_some_and(|s| s.available)).then(|| {
            ui::notice(cx)
                .flex_none()
                .w(rems(48.))
                .max_w_full()
                .items_start()
                .gap(rems(0.5))
                .child(tr("Could not refresh sync status. Showing the last known status."))
                .child(
                    ui::button("sync-reload", None, tr("Retry loading sync status"))
                        .outline()
                        .disabled(self.loading)
                        .on_click(cx.listener(|view, _, _, cx| view.refresh(cx))),
                )
                .into_any_element()
        });
        let transfer = self.transfer.as_ref().map(|(files, _)| files.clone());
        let page = workflow_page(
            "sync-document",
            std::iter::once(header.into_any_element()).chain(stale).chain([body]),
        );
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
            if phase == "connecting" { tr("Reconnecting this device") } else { tr("Reconnect this device") }
        } else if setup {
            tr("Create your sync password")
        } else if unlock {
            tr("Unlock your library")
        } else if phase == "ready" {
            tr("Automatic sync")
        } else if phase == "offline" {
            tr("Offline")
        } else {
            tr("Sync across your devices")
        };
        let line = if s.login_pending || attention || phase == "ready" {
            summary(s).0
        } else {
            phase_text(phase, s.configured).to_owned()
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
                    .bg(primary.opacity(0.1))
                    .child({
                        let glyph = ui::icon(icon).size(rems(1.25)).text_color(primary);
                        // The loader turns while this device connects or syncs, as the web interface's does.
                        if icon == "loader-circle" {
                            glyph
                                .with_animation(
                                    "sync-status-spinner",
                                    gpui::Animation::new(Duration::from_secs(1)).repeat(),
                                    |glyph, delta| {
                                        glyph.transform(gpui::Transformation::rotate(gpui::percentage(delta)))
                                    },
                                )
                                .into_any_element()
                        } else {
                            glyph.into_any_element()
                        }
                    }),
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
                tr("Account service"),
                ui::field_size(Input::new(&self.service)).disabled(self.busy() || s.login_pending),
            ));
            let origin = self.origin(s, cx);
            if self
                .discovery
                .as_ref()
                .is_some_and(|(asked, failed)| *failed && *asked == origin)
            {
                card = card.child(text(tr("Could not read this server’s sign-in methods. Check the HTTPS address and server version, or retry sign-in."), true, cx));
            }
        }
        if let Some(account) = &s.account_id {
            let short: String = account.chars().take(12).collect();
            card = card.child(small(message("Account {0}… · This device", &[&short]), cx));
        }
        if attention {
            card = card.child(self.attention_box(s, recovering, cx));
        }
        if !s.notices.is_empty() {
            card = card.child(self.notices_box(s, cx));
        }
        card = self.review_controls(card, s, cx);
        let waits = matches!(phase, "offline" | "signed_out" | "sign_in_required") && s.pending > 0;
        if (phase == "ready" || waits) && s.conflicts == 0 {
            card = card.child(text(
                if s.pending > 0 {
                    message("{0} waiting to sync.", &[&changes(s.pending)])
                } else {
                    tr("Hosts, Groups, tunnels, saved SSH passwords and managed SSH keys sync across your devices.").into()
                },
                true,
                cx,
            ));
        }
        if !s.configured {
            card = card.child(text(tr("Create an account in your browser using an email as its name and a Passkey. Email verification and email recovery are not used."), true, cx));
        }
        if s.service.is_none() {
            card = card.child(text(tr("Deploy your own sync server with Cloudflare Workers or Docker, then enter its HTTPS URL. Local mode works without an account."), true, cx));
        }
        card = self.password_form(card, s, window, cx);
        if s.cooldown_seconds > 0 {
            card = card.child(boxed(0.5, cx).text_size(rems(0.875)).child(message("Server cooldown: retry in {0} seconds. Local changes are retained; automatic sync will resume.", &[&s.cooldown_seconds])));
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
                        // Being offline is said above, with what it means.
                        .when(phase != "offline", |area| area.child(sync_problem(&problem)))
                        .child(disclosure("sync-details", tr("Technical details"), open, 0.75, move |_, cx| {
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
            card = card.child(text(tr("Signing in enables automatic sync for this library, saved SSH passwords and all managed SSH private keys."), true, cx));
        }
        card.child(self.settings(s, window, cx))
    }

    /// What the device needs before it can sync again, with the export of what it keeps.
    /// What syncing settled by itself, until the person puts it away.
    fn notices_box(&self, s: &Status, cx: &mut Context<Self>) -> gpui::Div {
        let ids: Vec<_> = s.notices.iter().map(|notice| notice.id.clone()).collect();
        boxed(0.5, cx)
            .gap(rems(0.75))
            .child(subheading(tr("Sync notes")))
            .child(text(tr("Changes made on your devices while they were apart overlapped. Here is the result."), true, cx))
            .children(s.notices.iter().map(|notice| text(crate::ai_request::reveal(&notice.text), false, cx)))
            .child(div().flex().child(
                ui::small_button("dismiss-notices", None, tr("Dismiss")).outline().on_click(cx.listener(move |view, _, _, cx| {
                    if view.core.dismiss_sync_notices(&ids).is_err() {
                        view.set_error(tr("Could not put the notices away. Try again."), true);
                    }
                    view.refresh(cx);
                    cx.notify();
                })),
            ))
    }

    fn attention_box(&self, s: &Status, recovering: bool, cx: &mut Context<Self>) -> gpui::Div {
        let net = self.busy() || s.cooldown_seconds > 0;
        let words = if recovering {
            if s.automatic_phase == "connecting" {
                tr("Verifying your encrypted library. Keep Lunport open; your local data and unsynced changes are retained.")
            } else {
                tr("Enter your sync password to reconnect this library. Hosts, Groups, SSH keys and unsynced changes are retained.")
            }
        } else if s.phase == "revoked" {
            tr("This device no longer has access to the encrypted library. Its saved local data has been retained.")
        } else if s.replacement_pending {
            tr("An older device recovery is incomplete. Its original files and progress are retained. If its original credentials are unavailable, export host and Group settings before rebuilding the library.")
        } else if s.needs_recovery {
            tr("Lunport cannot use this device’s saved credentials. Your local data is retained. Sign in to the same account and enter your sync password to reconnect here. Hosts, Groups, SSH keys and unsynced changes stay in this library.")
        } else if s.needs_reconciliation {
            tr("Review the restored local history before merging it into the encrypted library.")
        } else {
            tr("A device access change requires encryption key rotation. Keep an authorized device online and refresh to finish.")
        };
        let rekey = s.phase == "rekey";
        let expected = s.clone();
        boxed(0.5, cx)
            .items_start()
            .gap(rems(0.75))
            .child(text(words, false, cx))
            .when(rekey, |area| {
                area.child(
                    ui::button("finish-rotation", None, tr("Refresh and finish rotation"))
                        .outline()
                        .disabled(net)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.run(expected.clone(), SyncAction::RefreshAccount, cx)
                        })),
                )
            })
            .child(
                ui::button("export-retained", None, tr("Export retained host and Group settings…"))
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
        // A sign-in waiting in the browser can be cancelled here, whether this page or another one started it.
        if self.browser.is_some() || s.login_pending {
            let operation = self.browser.clone();
            return row.child(
                ui::button("cancel-login", None, tr("Cancel sign-in"))
                    .outline()
                    .on_click(cx.listener(move |view, _, _, cx| {
                        let cancelled = match &operation {
                            Some(operation) => {
                                operation.cancel();
                                Ok(())
                            }
                            None => view.core.cancel_sign_in(),
                        };
                        if cancelled.is_err() {
                            view.set_error(tr("Could not cancel sign-in."), true);
                        }
                        view.refresh(cx);
                        cx.notify();
                    })),
            );
        }
        let phase = s.automatic_phase;
        let changed = self.server_changed(s, cx);
        let origin = self.origin(s, cx);
        let offer = sign_in_offer(s);
        let mut sign_in = offer.map(|offer| {
            let expected = s.clone();
            let configured = s.configured;
            let button = ui::button(
                "sign-in",
                None,
                if configured { tr("Sign in again") } else { tr("Sign in and sync with Passkey") },
            );
            match offer {
                SignIn::Needed => button.primary(),
                SignIn::Aside => button.outline(),
            }
            .disabled(net || changed || origin.is_empty())
            .on_click(cx.listener(move |view, _, window, cx| {
                if configured {
                    let service = view.origin(&expected, cx);
                    view.request_login(expected.clone(), service, None, window, cx);
                } else {
                    view.sign_in(expected.clone(), LoginMethod::Passkey, window, cx);
                }
            }))
        });
        if offer == Some(SignIn::Needed) {
            row = row.children(sign_in.take());
        }
        if round_offer(s, self.error.is_some()) {
            let expected = s.clone();
            let clean = phase == "ready" && self.error.is_none() && s.error.is_none();
            row = row.child(
                ui::button("sync-now", None, if clean { tr("Sync now") } else { tr("Retry sync") })
                    .outline()
                    .disabled(net || s.syncing)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.run(expected.clone(), SyncAction::SyncNow, cx)
                    })),
            );
        }
        row = row.children(sign_in);
        if s.has_session && !s.automatic_sync {
            let expected = s.clone();
            row = row.child(
                ui::button("enable-automatic", None, tr("Enable automatic sync…"))
                    .outline()
                    .disabled(net)
                    .on_click(cx.listener(move |view, _, window, cx| {
                        let expected = expected.clone();
                        view.confirm(
                            tr("Enable automatic encrypted sync?"),
                            tr("Sync this library, including saved passwords and managed SSH private keys, to your approved devices."),
                            tr("Enable sync"),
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
                ui::button("sign-out", None, tr("Sign out"))
                    .outline()
                    .disabled(busy || s.login_pending)
                    .on_click(cx.listener(move |view, _, window, cx| {
                        let expected = expected.clone();
                        view.confirm(
                            tr("Sign out of this library?"),
                            tr("Automatic sync will stop on this device. You can keep editing this library here: changes are saved on this device and sync after you sign in again. Synced SSH and database passwords can’t be used here until then."),
                            tr("Sign out"),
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
            tr("Account and device settings"),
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
            area = area.child(small(message("Account ID: {0}", &[&account]), cx));
        }
        if let Some(device) = &s.device_id {
            area = area.child(small(message("Device ID: {0}", &[&device]), cx));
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
                ui::button("sign-in-provider", None, tr("Use external sign-in provider"))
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
                ui::button("refresh-account", None, tr("Refresh account"))
                    .outline()
                    .disabled(net)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.run(expected.clone(), SyncAction::RefreshAccount, cx)
                    })),
            );
        }
        area = self.device_controls(area, s, net, cx);
        area.child(
            ui::button("saved-workspaces", None, tr("Saved workspaces and exports…"))
                .outline()
                .disabled(self.busy())
                .on_click(cx.listener(|view, _, window, cx| view.open_transfer(window, cx))),
        )
    }

    fn toggle_settings(&mut self, _: Status, cx: &mut Context<Self>) {
        self.settings_open = !self.settings_open;
        // The account's devices are read when the settings open, as the web interface reads them, and read again when the list
        // shown is older than the half minute the web interface keeps it.
        if self.settings_open && (self.accounts.is_none() || stale(self.accounts_read)) {
            self.accounts = None;
            self.account_error = None;
        }
        self.follow_up(cx);
        cx.notify();
    }
}

/// Why a new sync password cannot be set yet, for the line under its fields: it is too short, or has not been typed the
/// same way twice. None before anything is typed, and once it can be set.
fn password_block(password: &str, confirmation: &str) -> Option<&'static str> {
    if password.is_empty() {
        None
    } else if password.chars().count() < 12 {
        Some(tr("Use at least 12 characters for your sync unlock password."))
    } else if confirmation.is_empty() {
        Some(tr("Enter the same password again to confirm it."))
    } else if password != confirmation {
        Some(tr("The passwords do not match."))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_sync_password_that_cannot_be_set_yet_says_why() {
        assert_eq!(password_block("", ""), None);
        assert_eq!(
            password_block("too-short", ""),
            Some("Use at least 12 characters for your sync unlock password.")
        );
        assert_eq!(
            password_block("long-enough-password", ""),
            Some("Enter the same password again to confirm it.")
        );
        assert_eq!(
            password_block("long-enough-password", "long-enough-passwor"),
            Some("The passwords do not match.")
        );
        assert_eq!(password_block("long-enough-password", "long-enough-password"), None);
    }

    /// A library in account sync, as this device sees it between two rounds: the sign-in kept in memory has lapsed.
    fn between_rounds() -> Status {
        Status {
            observation: "1".into(),
            available: true,
            configured: true,
            phase: "active".into(),
            automatic_phase: "ready",
            service: Some("https://sync.example.com".into()),
            account_id: Some("a".repeat(64)),
            device_id: Some("b".repeat(32)),
            has_session: false,
            account_authenticated: false,
            needs_recovery: false,
            reconnect_available: false,
            replacement_pending: false,
            needs_reconciliation: false,
            can_sync: true,
            login_pending: false,
            root_fingerprint: None,
            membership_head: None,
            authorization_epoch: None,
            pending: 0,
            conflicts: 0,
            notices: vec![],
            error: None,
            cooldown_seconds: 0,
            cooldown_until_ms: None,
            syncing: false,
            connecting: false,
            automatic_sync: true,
        }
    }
    fn offline(pending: usize) -> Status {
        Status {
            automatic_phase: "offline",
            error: Some("Could not contact the account service. Local changes are retained.".into()),
            pending,
            ..between_rounds()
        }
    }
    fn signed_out(pending: usize) -> Status {
        Status {
            phase: "signed_out".into(),
            automatic_phase: "signed_out",
            can_sync: false,
            pending,
            ..between_rounds()
        }
    }

    #[test]
    fn only_a_library_that_needs_a_sign_in_asks_for_one() {
        let line = |s: &Status| summary(s).0;
        assert_eq!(summary(&between_rounds()), ("Automatic encrypted sync".into(), "Sync now"));
        assert_eq!(line(&Status { pending: 2, ..between_rounds() }), "2 changes saved, waiting to sync");
        assert_eq!(summary(&offline(0)), ("Offline · Changes are saved on this device".into(), "Sync now"));
        assert_eq!(line(&offline(1)), "Offline · 1 change waiting to sync");
        assert_eq!(line(&offline(2)), "Offline · 2 changes waiting to sync");
        for (pending, expected) in [(0, "Sign in to resume sync"), (1, "Sign in to sync 1 change"), (3, "Sign in to sync 3 changes")] {
            assert_eq!(summary(&signed_out(pending)), (expected.into(), "Sign in"));
            let ended = Status { automatic_phase: "sign_in_required", can_sync: false, pending, ..between_rounds() };
            assert_eq!(summary(&ended), (expected.into(), "Sign in"));
        }
        // What only this device can settle still comes first.
        assert_eq!(line(&Status { phase: "revoked".into(), ..offline(2) }), "This device’s access was revoked");
    }

    #[test]
    fn what_syncing_settled_waits_in_the_status_bar_behind_what_needs_the_person() {
        let notice = |id: &str| lunport_service::desktop_core::sync_ui::SyncNotice { id: id.into(), text: "Host “web-1” was kept.".into() };
        let settled = |count: usize| Status { notices: (0..count).map(|n| notice(&n.to_string())).collect(), ..between_rounds() };
        assert_eq!(summary(&settled(1)), ("1 sync note to read".into(), "Read"));
        assert_eq!(summary(&settled(2)).0, "2 sync notes to read");
        assert_eq!(summary(&Status { conflicts: 1, ..settled(2) }).1, "Review conflicts");
        assert_eq!(summary(&Status { automatic_phase: "offline", ..settled(2) }).1, "Sync now");
    }

    #[test]
    fn the_page_offers_a_sign_in_where_one_helps_and_a_retry_where_a_round_can_run() {
        let error = || Some("synthetic problem".to_owned());
        let cases = [
            ("between rounds", between_rounds(), None, true),
            ("offline", offline(2), Some(SignIn::Aside), true),
            ("offline, signed in", Status { has_session: true, account_authenticated: true, ..offline(2) }, None, true),
            ("signed out", signed_out(2), Some(SignIn::Needed), false),
            (
                "sign-in ended",
                Status { automatic_phase: "sign_in_required", error: error(), ..between_rounds() },
                Some(SignIn::Needed),
                false,
            ),
            (
                "first sync",
                Status { phase: "enrolled".into(), automatic_phase: "syncing", ..between_rounds() },
                None,
                false,
            ),
            (
                "first sync interrupted",
                Status { phase: "enrolled".into(), automatic_phase: "syncing", error: error(), ..between_rounds() },
                None,
                true,
            ),
            (
                "revoked",
                Status { phase: "revoked".into(), automatic_phase: "needs_attention", ..between_rounds() },
                Some(SignIn::Needed),
                false,
            ),
            (
                "no account",
                Status { configured: false, ..signed_out(0) },
                Some(SignIn::Needed),
                false,
            ),
        ];
        for (case, status, sign_in, retry) in cases {
            assert_eq!(sign_in_offer(&status), sign_in, "{case}");
            assert_eq!(round_offer(&status, false), retry, "{case}");
        }
    }

    #[test]
    fn a_library_without_a_sign_in_says_that_editing_goes_on() {
        let never = phase_text("signed_out", false);
        assert!(never.starts_with("Use your own server to sync"));
        for phase in ["signed_out", "sign_in_required", "offline"] {
            let words = phase_text(phase, true);
            assert!(words.contains("keep editing"), "{phase}: {words}");
            assert!(!words.contains("read-only"), "{phase}: {words}");
            assert_eq!(words.contains("ign in again"), phase != "offline", "{phase}: {words}");
        }
        assert!(phase_text("signed_out", true).contains("Synced SSH and database passwords can’t be used here"));
    }
}
