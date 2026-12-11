//! User-initiated Google Cloud account and PAM management, and the hosts that connect through IAP.
use gpui::{App, Context, Entity, PromptLevel, SharedString, Window, div, prelude::*};
use gpui_component::input::{InputEvent, InputState};
use lunport_service::desktop_core::{DesktopCore, cloud::*};
use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::runtime::Handle;

mod form;
#[cfg(debug_assertions)]
mod preview;
mod render;
mod route_fields;
mod smoke;
mod words;
use form::Form;
pub(super) use route_fields::{IapFields, blank_route};
pub(super) use smoke::smoke;

/// The page's tabs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Accounts,
    Hosts,
    Pam,
}
enum Outcome {
    Accounts(CloudAccounts, CloudLibrary),
    Library(CloudLibrary),
    Access(PamCatalog, CloudLibrary),
    Changed(String),
    /// What an account action answered, for the dialog it runs in.
    Account(String),
    /// What a request for a grant was answered, for the dialog it was made in.
    Granted(PamStatusView),
}
struct Pending {
    cancel: Arc<AtomicBool>,
    cancellable: bool,
    url: Arc<Mutex<Option<String>>>,
}
/// An account action gcloud runs, shown in a dialog until it is closed: how it ended, once it did.
struct Running {
    action: AccountAction,
    ended: Option<Result<String, String>>,
}
pub(super) struct CloudDocument {
    core: Arc<DesktopCore>,
    runtime: Handle,
    page: Page,
    accounts: Option<CloudAccounts>,
    library: Option<CloudLibrary>,
    access: Option<Arc<PamCatalog>>,
    /// The entitlements and scopes the Access tab shows, with the answers of the requests made since they were read.
    overview: Option<PamOverview>,
    form: Option<Form>,
    /// What redraws the page as the open form's fields change.
    _watch: Vec<gpui::Subscription>,
    pending: Option<Pending>,
    /// Whether the library changed while a request was running, so that its hosts are read again when the request ends.
    reread: bool,
    running: Option<Running>,
    confirming: bool,
    note: Option<String>,
    error: Option<String>,
    /// The entitlements whose roles are unfolded.
    roles: HashSet<String>,
}
impl Drop for CloudDocument {
    fn drop(&mut self) {
        if let Some(p) = &self.pending {
            p.cancel.store(true, Ordering::Release);
        }
    }
}
impl CloudDocument {
    fn new(
        core: Arc<DesktopCore>,
        runtime: Handle,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Self {
        Self {
            core,
            runtime,
            page: Page::Accounts,
            accounts: None,
            library: None,
            access: None,
            overview: None,
            form: None,
            _watch: Vec::new(),
            pending: None,
            reread: false,
            running: None,
            confirming: false,
            note: None,
            error: None,
            roles: HashSet::new(),
        }
    }
    /// Keeps the hosts and routes the page lists current: a host saved in its editor, or changed on another device, is read
    /// again as the library reports the change.
    fn watch_library(&self, cx: &mut Context<Self>) {
        let mut changes = self.core.library_changes();
        cx.spawn(async move |view, cx| {
            while changes.changed().await.is_ok() {
                let seen = view.update(cx, |view, cx| {
                    if view.pending.is_some() {
                        view.reread = true;
                    } else {
                        view.reread_library(cx);
                    }
                });
                if seen.is_err() {
                    break;
                }
            }
        })
        .detach();
    }
    /// Reads the library's hosts and routes again without disturbing the page: nothing is cleared while it is read, and what
    /// the page says stays.
    fn reread_library(&mut self, cx: &mut Context<Self>) {
        let core = self.core.clone();
        let read = cx.background_executor().spawn(async move { core.cloud_library() });
        cx.spawn(async move |view, cx| {
            if let Ok(library) = read.await {
                let _ = view.update(cx, |view, cx| {
                    // A tab that is being read meanwhile shows the library itself when it has been.
                    if view.library.is_some() {
                        view.library = Some(library);
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }
    pub(super) fn busy(&self) -> bool {
        self.pending.is_some() || self.confirming
    }
    /// The page in the state the preview names after `cloud`.
    #[cfg(debug_assertions)]
    pub(super) fn preview(&mut self, state: &str, w: &mut Window, cx: &mut Context<Self>) {
        preview::show(self, state, w, cx);
    }
    /// Opens `form`, redrawing the page as its fields change.
    fn open_form(&mut self, form: Form, w: &mut Window, cx: &mut Context<Self>) {
        self._watch = form.watch(w, cx);
        self.form = Some(form);
        self.note = None;
        self.error = None;
        cx.notify();
    }
    fn close_form(&mut self, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        self.form = None;
        self._watch.clear();
        self.note = None;
        self.error = None;
        cx.notify();
    }
    fn switch(&mut self, page: Page, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() || self.form.is_some() || self.page == page {
            return;
        }
        self.page = page;
        self.load(false, w, cx);
    }
    fn run(
        &mut self,
        cancellable: bool,
        w: &mut Window,
        cx: &mut Context<Self>,
        op: impl FnOnce(
            &DesktopCore,
            &Handle,
            &AtomicBool,
            &mut dyn FnMut(String),
        ) -> Result<Outcome, String>
        + Send
        + 'static,
    ) {
        if self.busy() {
            return;
        }
        // A preview reaches neither gcloud nor Google: it shows what it was given.
        #[cfg(debug_assertions)]
        if preview::previewing() {
            self.error = Some("The preview does not run gcloud or call Google.".into());
            cx.notify();
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let url = Arc::new(Mutex::new(None));
        self.pending = Some(Pending {
            cancel: cancel.clone(),
            cancellable,
            url: url.clone(),
        });
        self.note = None;
        self.error = None;
        let core = self.core.clone();
        let runtime = self.runtime.clone();
        let work = cx.background_executor().spawn(async move {
            op(&core, &runtime, &cancel, &mut |value| {
                *url.lock().unwrap() = Some(value);
            })
        });
        if cancellable {
            let flag = self.pending.as_ref().unwrap().cancel.clone();
            cx.spawn(async move |view, cx| {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(300))
                        .await;
                    let waiting = view
                        .update(cx, |v, cx| {
                            if v.pending
                                .as_ref()
                                .is_some_and(|p| Arc::ptr_eq(&flag, &p.cancel))
                            {
                                cx.notify();
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or(false);
                    if !waiting {
                        break;
                    }
                }
            })
            .detach();
        }
        cx.spawn_in(w, async move |view, cx| {
            let result = work.await;
            let _ = cx.update(|window, cx| {
                view.update(cx, |v, cx| {
                    v.pending = None;
                    v.settle(result, window, cx);
                    if v.pending.is_none() && std::mem::take(&mut v.reread) {
                        v.reread_library(cx);
                    }
                    cx.notify();
                })
            });
        })
        .detach();
        cx.notify();
    }
    /// Takes what a call answered into the page.
    fn settle(&mut self, result: Result<Outcome, String>, window: &mut Window, cx: &mut Context<Self>) {
        match result {
            Ok(Outcome::Accounts(accounts, lib)) => {
                self.accounts = Some(accounts);
                self.library = Some(lib);
            }
            Ok(Outcome::Library(lib)) => self.library = Some(lib),
            Ok(Outcome::Access(access, lib)) => {
                self.overview = Some(access.overview.clone());
                self.access = Some(Arc::new(access));
                self.library = Some(lib);
            }
            Ok(Outcome::Changed(message)) => {
                self.form = None;
                self._watch.clear();
                self.load(false, window, cx);
                self.note = Some(message);
            }
            Ok(Outcome::Account(message)) => {
                if let Some(running) = &mut self.running {
                    running.ended = Some(Ok(message));
                }
                self.load(false, window, cx);
            }
            Ok(Outcome::Granted(status)) => {
                // The row the request was for shows the answer, as the dialog does.
                if let Some(Form::Grant { row, answer, .. }) = &mut self.form {
                    if let Some(overview) = &mut self.overview {
                        let key = words::entitlement_key(row);
                        for entry in &mut overview.entitlements {
                            if words::entitlement_key(entry) == key {
                                entry.state = status.state.clone();
                                entry.active_until_ms = status.active_until_ms;
                                entry.message = status.message.clone();
                            }
                        }
                    }
                    *answer = Some(status);
                }
            }
            Err(message) => match &mut self.running {
                Some(running) if running.ended.is_none() => running.ended = Some(Err(message)),
                _ => self.error = Some(message),
            },
        }
    }
    fn load(&mut self, relocate: bool, w: &mut Window, cx: &mut Context<Self>) {
        let page = self.page;
        #[cfg(debug_assertions)]
        if preview::previewing() {
            return preview::load(self, page, cx);
        }
        match page {
            Page::Accounts => self.accounts = None,
            Page::Pam => {
                self.access = None;
                self.overview = None;
            }
            Page::Hosts => self.library = None,
        }
        self.run(false, w, cx, move |core, runtime, _, _| {
            let lib = core.cloud_library()?;
            match page {
                Page::Accounts => Ok(Outcome::Accounts(
                    core.cloud_accounts(runtime, relocate)?,
                    lib,
                )),
                Page::Hosts => Ok(Outcome::Library(lib)),
                Page::Pam => Ok(Outcome::Access(core.cloud_pam()?, lib)),
            }
        });
    }
    fn confirm(
        &mut self,
        title: &str,
        details: &str,
        label: &str,
        w: &mut Window,
        cx: &mut Context<Self>,
        action: impl FnOnce(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) {
        if self.busy() {
            return;
        }
        self.confirming = true;
        let answer = w.prompt(
            PromptLevel::Warning,
            title,
            Some(details),
            &["Cancel", label],
            cx,
        );
        cx.spawn_in(w, async move |view, cx| {
            let confirmed = answer.await.ok() == Some(1);
            let _ = cx.update(|w, cx| {
                view.update(cx, |v, cx| {
                    v.confirming = false;
                    if confirmed {
                        action(v, w, cx);
                    }
                    cx.notify();
                })
            });
        })
        .detach();
        cx.notify();
    }
    /// Asks for an account action: straight to gcloud for a sign-in, to a confirmation in the web interface's words for the others.
    /// `routes` is how many routes use the account, `active` whether it is gcloud's active account.
    fn account_action(
        &mut self,
        action: AccountAction,
        routes: usize,
        active: bool,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match words::confirmation(&action, routes, active) {
            Some((title, body, button, _)) => {
                self.confirm(&title, &body.join("\n\n"), button, w, cx, move |v, w, cx| {
                    v.start_account_action(action, w, cx)
                })
            }
            None => self.start_account_action(action, w, cx),
        }
    }
    fn start_account_action(&mut self, action: AccountAction, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        self.running = Some(Running {
            action: action.clone(),
            ended: None,
        });
        self.run(true, w, cx, move |core, _, cancel, url| {
            core.cloud_account_action(&action, cancel, url)
                .map(Outcome::Account)
        });
    }
    fn cancel_pending(&mut self, cx: &mut Context<Self>) {
        if let Some(p) = &self.pending {
            p.cancel.store(true, Ordering::Release);
        }
        cx.notify();
    }
    fn submit(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        match self.form.as_ref() {
            Some(Form::Scope {
                kind,
                id,
                location,
                account,
            }) => {
                if form::text(id, cx).is_empty() {
                    self.error = Some("Enter a project ID, or a folder or organization number.".into());
                    cx.notify();
                    return;
                }
                let parent = Form::scope_parent(kind, id, cx);
                let loc = form::text(location, cx);
                let acct = account.value(cx);
                self.run(false, w, cx, move |core, _, _, _| {
                    core.save_cloud_scope(&parent, &loc, acct)?;
                    Ok(Outcome::Changed("Search scope saved.".into()))
                });
            }
            Some(Form::Grant {
                row,
                reason,
                duration,
                answer: None,
            }) => {
                let seconds = match form::minutes(duration, cx) {
                    Ok(v) if v / 60 <= words::max_minutes(row) => v,
                    Ok(_) => {
                        self.error = Some(format!(
                            "Enter a whole number from 1 to {} minutes.",
                            words::max_minutes(row)
                        ));
                        cx.notify();
                        return;
                    }
                    Err(e) => {
                        self.error = Some(e);
                        cx.notify();
                        return;
                    }
                };
                let Some(catalog) = self.access.clone() else {
                    return;
                };
                let reason = form::text(reason, cx);
                let row = row.clone();
                if reason.is_empty() {
                    self.error = Some("Enter a justification for Google PAM.".into());
                    cx.notify();
                    return;
                }
                // The dialog is the review: it names the entitlement, the account and the length before Request is pressed.
                self.run(true, w, cx, move |core, _, cancel, _| {
                    core.request_cloud_grant(&catalog, &row, &reason, seconds, cancel)
                        .map(Outcome::Granted)
                });
            }
            Some(Form::Grant { .. }) | None => {}
        }
    }
    /// Removes a search scope the person added, once confirmed.
    fn remove_scope(&mut self, scope: PamScope, w: &mut Window, cx: &mut Context<Self>) {
        let caption = format!(
            "{} · {} · {}",
            words::parent_label(&scope.parent),
            scope.location,
            scope.account.as_deref().unwrap_or(words::ACTIVE_ACCOUNT)
        );
        self.confirm(
            "Remove this PAM search scope?",
            &caption,
            "Remove",
            w,
            cx,
            move |v, w, cx| {
                v.run(false, w, cx, move |core, _, _, _| {
                    core.remove_cloud_scope(&scope)?;
                    Ok(Outcome::Changed("Search scope removed.".into()))
                })
            },
        );
    }
}

impl CloudDocument {
    /// The document, reading gcloud's accounts first.
    pub(super) fn open(core: Arc<DesktopCore>, runtime: Handle, w: &mut Window, cx: &mut App) -> Entity<Self> {
        let doc = cx.new(|cx| CloudDocument::new(core, runtime, w, cx));
        // A preview shows synthetic accounts.
        #[cfg(debug_assertions)]
        if preview::previewing() {
            doc.update(cx, |v, cx| v.preview("cloud", w, cx));
            return doc;
        }
        doc.update(cx, |v, cx| {
            v.load(false, w, cx);
            v.watch_library(cx);
        });
        doc
    }
}

