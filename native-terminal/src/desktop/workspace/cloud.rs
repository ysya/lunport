//! User-initiated Google Cloud account, IAP route and PAM management.
use super::{Content, Source, Tab, Workspace};
use gpui::{App, Context, Entity, PromptLevel, SharedString, Window, div, prelude::*, px};
use gpui_component::{
    Disableable,
    button::Button,
    input::{Input, InputEvent, InputState},
};
use lunport_service::desktop_core::{DesktopCore, HostDraft, cloud::*};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::runtime::Handle;

mod form;
mod render;
mod smoke;
use form::{Form, RouteForm};
pub(super) use smoke::smoke;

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
    Message(String),
    Username(OsLoginProfileView),
}
struct Pending {
    cancel: Arc<AtomicBool>,
    cancellable: bool,
    url: Arc<Mutex<Option<String>>>,
}
pub(super) struct CloudDocument {
    core: Arc<DesktopCore>,
    runtime: Handle,
    page: Page,
    accounts: Option<CloudAccounts>,
    library: Option<CloudLibrary>,
    entry_host: Option<String>,
    access: Option<Arc<PamCatalog>>,
    form: Option<Form>,
    search: Entity<InputState>,
    _search: gpui::Subscription,
    pending: Option<Pending>,
    confirming: bool,
    note: Option<String>,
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
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let search = form::input("", w, cx);
        let subscription = cx.subscribe(&search, |_, _, e: &InputEvent, cx| {
            if matches!(e, InputEvent::Change) {
                cx.notify();
            }
        });
        Self {
            core,
            runtime,
            page: Page::Accounts,
            accounts: None,
            library: None,
            entry_host: None,
            access: None,
            form: None,
            search,
            _search: subscription,
            pending: None,
            confirming: false,
            note: None,
        }
    }
    pub(super) fn busy(&self) -> bool {
        self.pending.is_some() || self.confirming
    }
    /// The page in the state the preview names after `cloud`.
    #[cfg(debug_assertions)]
    pub(super) fn preview(&mut self, _state: &str, _: &mut Window, _: &mut Context<Self>) {}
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
        let cancel = Arc::new(AtomicBool::new(false));
        let url = Arc::new(Mutex::new(None));
        self.pending = Some(Pending {
            cancel: cancel.clone(),
            cancellable,
            url: url.clone(),
        });
        self.note = None;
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
                    match result {
                        Ok(Outcome::Accounts(accounts, lib)) => {
                            v.accounts = Some(accounts);
                            v.library = Some(lib);
                        }
                        Ok(Outcome::Host(lib, host)) => {
                            v.library = Some(lib);
                            v.form = Some(Form::Route(RouteForm::new(Some(host), window, cx)));
                        }
                        Ok(Outcome::Library(lib)) => v.library = Some(lib),
                        Ok(Outcome::Access(access, lib)) => {
                            v.access = Some(Arc::new(access));
                            v.library = Some(lib);
                        }
                        Ok(Outcome::Message(message)) => v.note = Some(message),
                        Ok(Outcome::Changed(message)) => {
                            v.form = None;
                            v.load(false, window, cx);
                            v.note = Some(message);
                        }
                        Ok(Outcome::Username(profile)) => {
                            if let Some(Form::Route(f)) = &v.form {
                                if let Some(name) = profile.username.as_ref() {
                                    if !f.original.as_ref().is_some_and(|h| h.host.inherits_user) {
                                        f.username.update(cx, |i, cx| {
                                            i.set_value(name.clone(), window, cx)
                                        });
                                    }
                                }
                            }
                            let key = match profile.key_registered {
                                Some(true) => " · SSH key registered",
                                Some(false) => " · SSH key not registered",
                                None => "",
                            };
                            v.note = Some(format!(
                                "{} · {}{key}",
                                profile.account,
                                profile
                                    .username
                                    .as_deref()
                                    .unwrap_or("No OS Login username")
                            ));
                        }
                        Err(message) => v.note = Some(message),
                    }
                    cx.notify();
                })
            });
        })
        .detach();
        cx.notify();
    }
    fn load(&mut self, relocate: bool, w: &mut Window, cx: &mut Context<Self>) {
        let page = self.page;
        match page {
            Page::Accounts => self.accounts = None,
            Page::Pam => self.access = None,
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
    fn account_action(&mut self, action: AccountAction, w: &mut Window, cx: &mut Context<Self>) {
        let account = action.account().unwrap_or("a new Google account");
        let (label,details)=match &action {
            AccountAction::Add=>("Add account","Sign in with your browser. This stores Google credentials for gcloud and other tools on this computer.".to_owned()),
            AccountAction::SignIn{..}=>("Sign in again",format!("Renew {account} in your browser for gcloud and other tools on this computer.")),
            AccountAction::Remove{..}=>("Revoke account",format!("Revoke {account} at Google and remove its gcloud credentials from this computer. Other tools using this sign-in will be affected.")),
            AccountAction::Activate{..}=>("Make active",format!("Make {account} the active identity for gcloud and other tools using this configuration.")),
        };
        self.confirm(label, &details, label, w, cx, move |v, w, cx| {
            v.run(true, w, cx, move |core, _, cancel, url| {
                core.cloud_account_action(&action, cancel, url)
                    .map(Outcome::Changed)
            })
        });
    }
    fn submit(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        match self.form.as_ref() {
            Some(Form::Route(form)) => {
                let (draft, route) = match form.read(cx) {
                    Ok(v) => v,
                    Err(e) => {
                        self.note = Some(e);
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
                parent,
                location,
                account,
            }) => {
                let parent = form::text(parent, cx);
                let loc = form::text(location, cx);
                let acct = form::optional(account, cx);
                self.run(false, w, cx, move |core, _, _, _| {
                    core.save_cloud_scope(&parent, &loc, acct)?;
                    Ok(Outcome::Changed("Search scope saved.".into()))
                });
            }
            Some(Form::Grant {
                row,
                reason,
                duration,
            }) => {
                let seconds = match form::minutes(duration, cx) {
                    Ok(v) => v,
                    Err(e) => {
                        self.note = Some(e);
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
                    self.note = Some("Enter a justification for Google PAM.".into());
                    cx.notify();
                    return;
                }
                let details = format!(
                    "{}\nAccount: {}\nDuration: {} minutes\nJustification: {}",
                    row.name,
                    row.account.as_deref().unwrap_or("Active gcloud account"),
                    seconds / 60,
                    reason
                );
                self.confirm(
                    "Request this privileged grant?",
                    &details,
                    "Request grant",
                    w,
                    cx,
                    move |v, w, cx| {
                        v.run(true, w, cx, move |core, _, cancel, _| {
                            let status =
                                core.request_cloud_grant(&catalog, &row, &reason, seconds, cancel)?;
                            Ok(Outcome::Changed(format!(
                                "Grant status: {}.",
                                status.state.replace('_', " ")
                            )))
                        });
                    },
                );
            }
            None => {}
        }
    }
    fn route_tools(&mut self, username: bool, w: &mut Window, cx: &mut Context<Self>) {
        let Some(Form::Route(f)) = &self.form else {
            return;
        };
        let project = form::text(&f.project, cx);
        let account = form::optional(&f.account, cx);
        let loc = form::text(&f.location, cx);
        let host = f.original.clone();
        self.run(false, w, cx, move |core, _, _, _| {
            if username {
                core.cloud_os_login(&project, account.as_deref(), host.as_ref())
                    .map(Outcome::Username)
            } else {
                let ids = core.cloud_pam_suggestions(&project, &loc, account.as_deref())?;
                Ok(Outcome::Message(if ids.is_empty() {
                    "No entitlement suggestions found.".into()
                } else {
                    format!("Entitlement IDs: {}", ids.join(", "))
                }))
            }
        });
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
