//! User-initiated Google Cloud account, IAP route and PAM management.
use super::{Content, Source, Tab, Workspace};
use gpui::{App, Context, Entity, PromptLevel, SharedString, Window, div, prelude::*};
use gpui_component::input::{InputEvent, InputState};
use lunport_service::desktop_core::{DesktopCore, HostDraft, cloud::*};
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
use form::{Form, RouteForm};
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
    Host(CloudLibrary, CloudHost),
    Access(PamCatalog, CloudLibrary),
    Changed(String),
    /// What an account action answered, for the dialog it runs in.
    Account(String),
    /// What a request for a grant was answered, for the dialog it was made in.
    Granted(PamStatusView),
    /// What a check through IAP found, for the route's form.
    Checked(String),
    Username(OsLoginProfileView),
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
    entry_host: Option<String>,
    access: Option<Arc<PamCatalog>>,
    /// The entitlements and scopes the Access tab shows, with the answers of the requests made since they were read.
    overview: Option<PamOverview>,
    form: Option<Form>,
    /// What redraws the page as the open form's fields change.
    _watch: Vec<gpui::Subscription>,
    pending: Option<Pending>,
    running: Option<Running>,
    confirming: bool,
    note: Option<String>,
    error: Option<String>,
    /// The entitlements whose roles are unfolded.
    roles: HashSet<String>,
    /// Where the route's form is scrolled to.
    scroll: gpui::ScrollHandle,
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
            entry_host: None,
            access: None,
            overview: None,
            form: None,
            _watch: Vec::new(),
            pending: None,
            running: None,
            confirming: false,
            note: None,
            error: None,
            roles: HashSet::new(),
            scroll: gpui::ScrollHandle::new(),
        }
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
    /// Opens the route of `host`, or of a new host, with gcloud's accounts to choose from when they were read.
    fn open_route(&mut self, host: Option<CloudHost>, w: &mut Window, cx: &mut Context<Self>) {
        let mut form = RouteForm::new(host, w, cx);
        form.offer_accounts(self.accounts.as_ref().map(|a| &a.accounts), w, cx);
        self.open_form(Form::Route(form), w, cx);
        self.route_changed(cx);
    }
    /// The open route's own fields.
    fn route_fields(&mut self) -> Option<&mut IapFields> {
        match &mut self.form {
            Some(Form::Route(form)) => Some(&mut form.iap),
            _ => None,
        }
    }
    /// Looks up the entitlements the open route's account may request, once its fields name a lookup not made yet.
    fn route_changed(&mut self, cx: &mut Context<Self>) {
        let core = self.core.clone();
        if let Some(fields) = self.route_fields() {
            fields.look_up(&core, Self::route_fields, cx);
        }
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
            Ok(Outcome::Host(lib, host)) => {
                self.library = Some(lib);
                self.open_route(Some(host), window, cx);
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
            Ok(Outcome::Checked(message)) => {
                if let Some(Form::Route(f)) = &mut self.form {
                    f.checked = Some(message);
                }
            }
            Ok(Outcome::Username(profile)) => {
                if let Some(Form::Route(f)) = &mut self.form {
                    match profile.username.as_ref() {
                        Some(name) => {
                            if !f.original.as_ref().is_some_and(|h| h.host.inherits_user) {
                                f.username
                                    .update(cx, |i, cx| i.set_value(name.clone(), window, cx));
                            }
                            let key = if profile.key_registered == Some(false) {
                                " This key is not registered with OS Login yet; it is registered at the first connection."
                            } else {
                                ""
                            };
                            f.os_note = Some(format!("OS Login username: {name}.{key}"));
                        }
                        None => {
                            self.error = Some(format!(
                                "OS Login has no POSIX account for {} in this project; the project may not have OS Login enabled.",
                                profile.account
                            ))
                        }
                    }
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
            Some(Form::Route(form)) => {
                let (draft, route) = match form.read(cx) {
                    Ok(v) => v,
                    Err(e) => {
                        self.error = Some(e);
                        cx.notify();
                        return;
                    }
                };
                let original = form.original.clone();
                self.run(false, w, cx, move |core, _, _, _| {
                    core.save_cloud_host(original.as_ref(), draft, Some(route))?;
                    Ok(Outcome::Changed("IAP host saved.".into()))
                });
            }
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
    /// Looks up the route's OS Login username.
    fn os_login_username(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some(Form::Route(f)) = &self.form else {
            return;
        };
        let project = f.iap.project(cx);
        let account = f.iap.account(cx);
        let host = f.original.clone();
        self.run(false, w, cx, move |core, _, _, _| {
            core.cloud_os_login(&project, account.as_deref(), host.as_ref())
                .map(Outcome::Username)
        });
    }
    /// Checks whether this computer reaches the route's instance through IAP.
    fn check_route(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some(Form::Route(f)) = &self.form else {
            return;
        };
        let Some(host) = f.original.clone() else {
            return;
        };
        self.run(false, w, cx, move |core, runtime, _, _| {
            core.check_cloud_route(runtime, &host).map(Outcome::Checked)
        });
    }
    /// Removes the route of the host the form is open on, once confirmed.
    fn remove_route(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some(Form::Route(f)) = &self.form else {
            return;
        };
        let Some(host) = f.original.clone() else {
            return;
        };
        let detail = format!(
            "{} will use its saved SSH address {}.",
            host.host.draft.alias, host.host.draft.hostname
        );
        self.confirm(
            "Remove the IAP route?",
            &detail,
            "Remove route",
            w,
            cx,
            move |v, w, cx| {
                v.run(false, w, cx, move |core, _, _, _| {
                    core.save_cloud_host(Some(&host), host.host.draft.clone(), None)?;
                    Ok(Outcome::Changed("IAP route removed.".into()))
                })
            },
        );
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
    /// The document, reading what it shows first: the accounts, or with `host_id` the route of that host.
    pub(super) fn open(
        core: Arc<DesktopCore>,
        runtime: Handle,
        host_id: Option<&str>,
        w: &mut Window,
        cx: &mut App,
    ) -> Entity<Self> {
        let doc = cx.new(|cx| CloudDocument::new(core, runtime, w, cx));
        // A preview shows synthetic accounts, and the route of a host as the library has it.
        #[cfg(debug_assertions)]
        if preview::previewing() {
            let state = if host_id.is_some() { "cloud-route" } else { "cloud" };
            doc.update(cx, |v, cx| v.preview(state, w, cx));
            return doc;
        }
        if let Some(host) = host_id {
            let host = host.to_owned();
            doc.update(cx, |v, cx| {
                v.entry_host = Some(host.clone());
                v.page = Page::Hosts;
                v.run(false, w, cx, move |core, _, _, _| {
                    let lib = core.cloud_library()?;
                    if !lib.writable {
                        return Err("The library is read-only.".into());
                    }
                    let saved = lib
                        .hosts
                        .iter()
                        .find(|h| h.host.id == host)
                        .cloned()
                        .ok_or("The selected SSH host is unavailable.")?;
                    Ok(Outcome::Host(lib, saved))
                });
            });
        } else {
            doc.update(cx, |v, cx| v.load(false, w, cx));
        }
        doc
    }
}

impl Workspace {
    pub(super) fn open_cloud(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.open_cloud_document(None, w, cx);
    }
    pub(super) fn open_cloud_document(
        &mut self,
        host_id: Option<&str>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(id) = self
            .tabs
            .iter()
            .find(|t| matches!(&t.content, Content::Cloud(doc) if doc.read(cx).entry_host.as_deref()==host_id))
            .map(|t| t.id)
        {
            self.select(id, w, cx);
            return;
        }
        let Source::Owned { core, runtime } = &self.source else {
            return;
        };
        let doc = CloudDocument::open(core.clone(), runtime.clone(), host_id, w, cx);
        let name = match host_id {
            Some(_) => self
                .records
                .as_ref()
                .and_then(|s| s.hosts.iter().find(|h| Some(h.id.as_str()) == host_id))
                .map(|h| format!("IAP · {}", h.draft.alias))
                .unwrap_or_else(|| "IAP route".into()),
            None => "Google Cloud".into(),
        };
        let id = self.next_id;
        self.next_id += 1;
        self.tabs.push(Tab {
            id,
            name,
            content: Content::Cloud(doc),
        });
        self.select(id, w, cx);
    }
}
