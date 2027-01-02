//! User-initiated Google Cloud account and PAM management, and the hosts that connect through IAP.
use crate::i18n::{message, tr};
use gpui::{App, Context, Entity, PathPromptOptions, PromptLevel, SharedString, Window, div, prelude::*};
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
mod identity;
#[cfg(debug_assertions)]
mod preview;
mod render;
mod route_fields;
mod smoke;
mod words;
use form::Form;
pub(super) use identity::{IdentityChanged, IdentityPick};
pub(crate) use words::{account as account_label, identity as identity_label};
pub(super) use route_fields::{ACCOUNTS_HINT, IapFields, blank_route};
pub(super) use smoke::smoke;

/// The page's tabs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Accounts,
    Hosts,
    Pam,
}
enum Outcome {
    Accounts(CloudSignIns, CloudLibrary),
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
    /// The profile it acts on; none for the default one.
    profile: Option<String>,
    ended: Option<Result<String, String>>,
}
pub(super) struct CloudDocument {
    core: Arc<DesktopCore>,
    runtime: Handle,
    page: Page,
    accounts: Option<CloudSignIns>,
    library: Option<CloudLibrary>,
    access: Option<Arc<PamCatalog>>,
    /// The entitlements and scopes the Access tab shows, with the answers of the requests made since they were read.
    overview: Option<PamOverview>,
    form: Option<Form>,
    /// What redraws the page as the open form's fields change.
    _watch: Vec<gpui::Subscription>,
    pending: Option<Pending>,
    /// Whether the library or this computer's profiles changed while a request was running, a form was open or an answer was awaited, so that
    /// they are read again when it ends.
    reread: bool,
    running: Option<Running>,
    confirming: bool,
    note: Option<String>,
    error: Option<String>,
    /// The entitlements whose roles are unfolded.
    roles: HashSet<(GoogleIdentity, String)>,
}
/// Whether the profiles of this computer, or the folders they stand for, are others `now` than those `shown`.
fn other_profiles(shown: &CloudSignIns, now: &[CloudProfile]) -> bool {
    let shown = shown.profiles.iter().map(|row| (&row.profile.name, &row.profile.folder));
    !shown.eq(now.iter().map(|profile| (&profile.name, &profile.folder)))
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
    /// Keeps what the page lists current: a host saved in its editor or changed on another device, and a profile an AI client
    /// proposed and the person allowed, are read again as the library reports the change.
    fn watch_library(&self, w: &mut Window, cx: &mut Context<Self>) {
        let mut changes = self.core.library_changes();
        cx.spawn_in(w, async move |view, cx| {
            while changes.changed().await.is_ok() {
                let seen = view.update_in(cx, |view, w, cx| {
                    if view.pending.is_some() {
                        view.reread = true;
                    } else {
                        view.reread_library(w, cx);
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
    /// the page says stays. The accounts are read again only when the profiles are others than those shown.
    fn reread_library(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let core = self.core.clone();
        let read = cx.background_executor().spawn(async move { (core.cloud_library(), core.cloud_profiles()) });
        cx.spawn_in(w, async move |view, cx| {
            let (library, profiles) = read.await;
            if let Ok(library) = library {
                let _ = view.update_in(cx, |view, w, cx| {
                    // A tab that is being read meanwhile shows the library itself when it has been.
                    if view.library.is_some() {
                        view.library = Some(library);
                        cx.notify();
                    }
                    let shown = view.accounts.as_ref().filter(|_| view.page == Page::Accounts);
                    if shown.zip(profiles.ok()).is_some_and(|(shown, now)| other_profiles(shown, &now)) {
                        if view.pending.is_some() || view.form.is_some() || view.confirming {
                            view.reread = true;
                        } else {
                            view.load(false, w, cx);
                        }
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
    fn close_form(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        if std::mem::take(&mut self.reread) {
            self.reread_library(w, cx);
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
            self.error = Some(tr("The preview does not run gcloud or call Google.").into());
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
                        v.reread_library(window, cx);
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
                    core.cloud_sign_ins(runtime, relocate)?,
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
            &[tr("Cancel"), label],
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
                    if v.pending.is_none() && std::mem::take(&mut v.reread) {
                        v.reread_library(w, cx);
                    }
                    cx.notify();
                })
            });
        })
        .detach();
        cx.notify();
    }
    /// Asks for an account action in `profile`: straight to gcloud for a sign-in, to a confirmation in the web interface's words for the
    /// others.
    fn account_action(
        &mut self,
        action: AccountAction,
        profile: Option<String>,
        standing: words::Standing,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match words::confirmation(&action, profile.as_deref(), standing) {
            Some((title, body, button, _)) => {
                self.confirm(&title, &body.join("\n\n"), button, w, cx, move |v, w, cx| {
                    v.start_account_action(action, profile, w, cx)
                })
            }
            None => self.start_account_action(action, profile, w, cx),
        }
    }
    fn start_account_action(&mut self, action: AccountAction, profile: Option<String>, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        self.running = Some(Running {
            action: action.clone(),
            profile: profile.clone(),
            ended: None,
        });
        self.run(true, w, cx, move |core, _, cancel, url| {
            core.cloud_account_action(profile.as_deref(), &action, cancel, url)
                .map(Outcome::Account)
        });
    }
    /// Opens the dialog that adds a profile, or with `profile` the one that chooses its gcloud folder.
    fn edit_profile(&mut self, profile: Option<&CloudProfile>, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        let form = Form::profile(profile, w, cx);
        if let Form::Profile { of, name, folder, .. } = &form {
            let first = if of.is_some() { folder } else { name };
            first.update(cx, |input, cx| input.focus(w, cx));
        }
        self.open_form(form, w, cx);
    }
    /// Asks for the gcloud folder of the open profile dialog and puts its path in the field.
    fn browse_folder(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        let chosen = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(tr("Choose the gcloud folder").into()),
        });
        cx.spawn_in(w, async move |view, cx| {
            let chosen = match chosen.await {
                Ok(Ok(Some(paths))) => Ok(paths.into_iter().next()),
                Ok(Ok(None)) => Ok(None),
                _ => Err(tr("Could not open the file picker.")),
            };
            let _ = view.update_in(cx, |v, w, cx| {
                // The dialog may have been closed, or its save started, while the picker was open.
                let Some(Form::Profile { folder, .. }) = v.form.as_ref().filter(|_| v.pending.is_none()) else {
                    return;
                };
                match chosen {
                    Ok(Some(path)) => folder.update(cx, |input, cx| input.set_value(path.display().to_string(), w, cx)),
                    Ok(None) => {}
                    Err(error) => v.error = Some(error.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }
    /// Has this computer forget the folder of `profile`, once confirmed.
    fn remove_profile(&mut self, profile: String, uses: usize, w: &mut Window, cx: &mut Context<Self>) {
        let (title, body) = words::forgetting(&profile, uses);
        self.confirm(&title, &body.join("\n\n"), tr("Remove"), w, cx, move |v, w, cx| {
            v.run(false, w, cx, move |core, _, _, _| {
                core.remove_cloud_profile(&profile)?;
                Ok(Outcome::Changed(tr("Google Cloud profile removed from this computer.").into()))
            })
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
                google,
            }) => {
                if form::text(id, cx).is_empty() {
                    self.error = Some(tr("Enter a project ID, or a folder or organization number.").into());
                    cx.notify();
                    return;
                }
                let parent = Form::scope_parent(kind, id, cx);
                let loc = form::text(location, cx);
                let who = google.read(cx).value();
                self.run(false, w, cx, move |core, _, _, _| {
                    core.save_cloud_scope(&parent, &loc, who)?;
                    Ok(Outcome::Changed(tr("Search scope saved.").into()))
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
                        self.error = Some(message("Enter a whole number from 1 to {0} minutes.", &[&words::max_minutes(row)]));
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
                    self.error = Some(tr("Enter a justification for Google PAM.").into());
                    cx.notify();
                    return;
                }
                // The dialog is the review: it names the entitlement, the account and the length before Request is pressed.
                self.run(true, w, cx, move |core, _, cancel, _| {
                    core.request_cloud_grant(&catalog, &row, &reason, seconds, cancel)
                        .map(Outcome::Granted)
                });
            }
            Some(Form::Profile { of, replace, name, folder }) => {
                let (name, folder, replace) = (of.clone().unwrap_or_else(|| form::text(name, cx)), form::text(folder, cx), *replace);
                self.run(false, w, cx, move |core, _, _, _| {
                    core.save_cloud_profile(&name, &folder, replace).map_err(|error| tr(&error).to_owned())?;
                    Ok(Outcome::Changed(tr("Google Cloud profile saved on this computer.").into()))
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
            words::identity(&scope.google())
        );
        self.confirm(
            tr("Remove this PAM search scope?"),
            &caption,
            tr("Remove"),
            w,
            cx,
            move |v, w, cx| {
                v.run(false, w, cx, move |core, _, _, _| {
                    core.remove_cloud_scope(&scope)?;
                    Ok(Outcome::Changed(tr("Search scope removed.").into()))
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
            v.watch_library(w, cx);
        });
        doc
    }
}

