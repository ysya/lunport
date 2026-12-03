//! Foreground account management. Opening the document reads only local status.
mod account;
mod separate;
mod devices;
mod reviews;
mod smoke;
use gpui::{
    App, Context, ElementId, Entity, FocusHandle, PromptLevel, SharedString, Window, div,
    prelude::*, px, rgb,
};
use gpui_component::{
    Disableable,
    button::Button,
    input::{Input, InputState},
};
use lunport_service::desktop_core::{
    DesktopCore,
    sync_ui::{
        AccountDevices, AccountSelection, BrowserOperation, LoginMethod, MembershipDevices,
        MembershipSelection, Status, SyncAction, SyncResult, same_scope,
    },
};
pub(super) use smoke::smoke;
use std::{sync::Arc, time::Duration};

pub(super) struct SyncDocument {
    core: Arc<DesktopCore>,
    focus: FocusHandle,
    service: Entity<InputState>,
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
    loading: bool,
    dirty: bool,
    working: bool,
    confirming: bool,
    browser: Option<Arc<BrowserOperation>>,
}

impl SyncDocument {
    /// The page in the state the preview names after `sync`.
    #[cfg(debug_assertions)]
    pub(super) fn preview(&mut self, _state: &str, _: &mut Window, _: &mut Context<Self>) {}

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
        let mut doc = Self {
            core,
            focus: cx.focus_handle(),
            service: cx
                .new(|cx| InputState::new(window, cx).placeholder("https://sync.example.com")),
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
            working: false,
            confirming: false,
            loading: false,
            dirty: false,
            browser: None,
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
    pub(super) fn clear_secrets(&mut self, cx: &mut Context<Self>) {
        self.passwords = None;
        self.reviews = Default::default();
        self.review_generation += 1;
        cx.notify();
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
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
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_status(&mut self, result: Result<Status, String>, cx: &mut Context<Self>) {
        let status = match result {
            Ok(status) => status,
            Err(error) => {
                self.status = None;
                self.clear_secrets(cx);
                self.accounts = None;
                self.membership = None;
                self.methods = None;
                self.error = Some(error);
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
            let _ = view.update(cx, |view, cx| {
                view.working = false;
                view.browser = None;
                let still_current = status.as_ref().is_ok_and(|s| same_scope(s, &expected));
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
                            view.error = Some("No supported sign-in method is available.".into());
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
                        view.accounts = None;
                        view.membership = None;
                        view.error = Some(error);
                    }
                    _ => {}
                }
                if view.dirty {
                    view.refresh(cx);
                }
                cx.notify();
            });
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
                self.error = Some(error);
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
            self.error = Some(error.into());
            cx.notify();
        } else {
            self.run(status, SyncAction::password(password.to_string()), cx);
        }
    }
}

impl Drop for SyncDocument {
    fn drop(&mut self) {
        if let Some(operation) = &self.browser {
            operation.cancel();
        }
    }
}

fn button(
    id: impl Into<ElementId>,
    label: &'static str,
    disabled: bool,
    cx: &Context<SyncDocument>,
    click: impl Fn(&mut SyncDocument, &mut Window, &mut Context<SyncDocument>) + 'static,
) -> Button {
    Button::new(id)
        .label(label)
        .disabled(disabled)
        .on_click(cx.listener(move |view, _, window, cx| click(view, window, cx)))
}

fn phase_description(status: &Status) -> &'static str {
    match status.automatic_phase {
        "signed_out" => "Signed out",
        "sign_in_required" => "Sign in again to resume sync",
        "password_setup" => "Create your sync unlock password",
        "password_unlock" => "Unlock the encrypted library on this device",
        "password_recovery" => "Reconnect this device with your sync password",
        "connecting" => "Verifying and connecting this device…",
        "syncing" => "Preparing the encrypted library…",
        "ready" if status.syncing => "Syncing the encrypted library…",
        "ready" => "Encrypted library ready",
        _ if status.needs_reconciliation => "Restored local history needs review before syncing.",
        _ if status.phase == "rekey" => "Refresh the account to finish encryption key rotation.",
        _ if status.phase == "revoked" => "This device’s cloud access has been revoked.",
        _ => "Sync needs attention",
    }
}

impl Render for SyncDocument {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.busy();
        let pane = div()
            .id("sync-document")
            .track_focus(&self.focus)
            .size_full()
            .overflow_y_scroll()
            .p_4();
        let mut form = div()
            .flex()
            .flex_col()
            .gap_3()
            .max_w(px(720.))
            .child(div().text_lg().child("Sync"))
            .child(button(
                "sync-read",
                "Refresh status",
                busy || self.loading,
                cx,
                |v, _, cx| {
                    v.error = None;
                    v.refresh(cx);
                },
            ));
        let Some(s) = self.status.as_ref().cloned() else {
            return pane.child(
                form.child(
                    self.error
                        .clone()
                        .unwrap_or_else(|| "Reading sync status…".into()),
                ),
            );
        };
        form = form.child(phase_description(&s));
        if !s.available {
            return pane.child(form.child("Account sync is unavailable in this build."));
        }
        if let Some(origin) = &s.service {
            form = form.child(format!("Server  {}", origin.escape_debug()));
        }
        if let (Some(account), Some(device)) = (&s.account_id, &s.device_id) {
            form = form
                .child(format!("Account  {account}"))
                .child(format!("This device  {device}"));
        }
        if s.configured {
            form = form.child(format!(
                "{} pending changes · {} conflicts",
                s.pending, s.conflicts
            ));
        }
        let net = busy || s.cooldown_seconds > 0 || s.login_pending;
        if s.cooldown_seconds > 0 {
            form = form.child(format!(
                "Server cooldown · retry in {} seconds",
                s.cooldown_seconds
            ));
        }
        form = self.account_controls(form, &s, net, window, cx);
        form = self.device_controls(form, &s, net, cx);
        form = self.review_controls(form, &s, net, cx);
        if s.configured && s.phase != "signed_out" {
            let expected = s.clone();
            form = form.child(button("sign-out", "Sign out…", busy || s.login_pending, cx, move |v, w, cx| {
                let expected = expected.clone();
                v.confirm("Sign out of this library?", "Automatic sync will stop on this device. Its local library and encrypted edits are retained.", "Sign out", w, cx, move |v, cx| v.run(expected, SyncAction::SignOut, cx));
            }));
        }
        if self.working {
            form = form.child("Working…");
        }
        if let Some(message) = &self.notice {
            form = form.child(message.clone());
        }
        if let Some(error) = self.error.as_ref().or(s.error.as_ref()) {
            form = form.child(
                div()
                    .text_color(rgb(crate::settings::palette(cx).error))
                    .child(error.escape_debug().to_string()),
            );
        }
        pane.child(form)
    }
}
