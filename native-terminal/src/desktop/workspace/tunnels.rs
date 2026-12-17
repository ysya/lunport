//! The human-operated SSH tunnels document. Dropping the page leaves its running tunnels in the owner.
use crate::i18n::{message, tr};
use crate::approval::ApprovalView;
use gpui::{AnyView, App, Context, Entity, PromptLevel, Task, Window, prelude::*};
use gpui_component::input::InputState;
use lunport_service::desktop_core::{DesktopCore, terminal::Prompt, tunnels::*};
use std::{collections::HashMap, sync::Arc, time::Duration};
mod form;
mod render;
mod smoke;
use form::Form;

pub(super) use smoke::smoke;

enum Change {
    Save(Option<TunnelRule>, TunnelRule),
    Delete(TunnelRule),
    Start(TunnelRule),
    Stop(TunnelRow),
}

impl Change {
    fn run(self, core: &Arc<DesktopCore>) -> Result<(), String> {
        match self {
            Self::Save(original, rule) => core.save_tunnel(original.as_ref(), rule),
            Self::Delete(rule) => core.delete_tunnel(&rule),
            Self::Start(rule) => core.start_tunnel(&rule),
            Self::Stop(row) => core.stop_tunnel(&row),
        }
    }
}

pub(super) struct TunnelDocument {
    core: Arc<DesktopCore>,
    catalog: Option<TunnelCatalog>,
    /// Whether a sync account is set up, which decides what the page says of where its rules go.
    connected: bool,
    /// The field that narrows the rows, made when the page is first drawn.
    search: Option<Entity<InputState>>,
    form: Option<Form>,
    _kind: Option<gpui::Subscription>,
    approvals: HashMap<String, Entity<ApprovalView>>,
    busy: bool,
    revision: u64,
    error: Option<String>,
    load_error: Option<String>,
    _poll: Task<()>,
}

impl TunnelDocument {
    pub(super) fn new(core: Arc<DesktopCore>, cx: &mut Context<Self>) -> Self {
        let poll_core = core.clone();
        let poll = cx.spawn(async move |view, cx| {
            loop {
                let Ok(revision) = view.update(cx, |view, _| view.revision) else {
                    break;
                };
                let core = poll_core.clone();
                let (result, connected) = cx
                    .background_executor()
                    .spawn(async move {
                        let connected = core.sync_linked();
                        (core.tunnel_catalog(), connected)
                    })
                    .await;
                if view
                    .update(cx, |view, cx| {
                        let linked = super::polled::store(&mut view.connected, connected);
                        // A reading equal to what the page shows changes nothing, so it is not drawn again.
                        if !view.busy
                            && view.revision == revision
                            && (linked
                                || super::polled::differs(&view.catalog, &view.load_error, &result))
                        {
                            view.loaded(result, cx);
                        }
                    })
                    .is_err()
                {
                    break;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(800))
                    .await;
            }
        });
        Self {
            core,
            catalog: None,
            connected: false,
            search: None,
            form: None,
            _kind: None,
            approvals: Default::default(),
            busy: false,
            revision: 0,
            error: None,
            load_error: None,
            _poll: poll,
        }
    }
    pub(super) fn saving(&self) -> bool {
        self.busy
    }
    /// The page with the editor of a new rule open, for the preview.
    #[cfg(debug_assertions)]
    pub(super) fn preview(&mut self, state: &str, window: &mut Window, cx: &mut Context<Self>) {
        if state == "new-tunnel" {
            let catalog = self.core.tunnel_catalog();
            self.loaded(catalog, cx);
            self.edit(None, window, cx);
        }
    }
    fn loaded(&mut self, result: Result<TunnelCatalog, String>, cx: &mut Context<Self>) {
        match result {
            Ok(catalog) => {
                self.load_error = None;
                let old = std::mem::take(&mut self.approvals);
                let mut prior = old;
                for row in &catalog.rows {
                    let Some(prompt) = row.prompt.clone() else {
                        continue;
                    };
                    let key = prompt_id(&prompt).to_owned();
                    let surface = prior.remove(&key).unwrap_or_else(|| {
                        let core = self.core.clone();
                        let row = row.clone();
                        cx.new(|_| {
                            ApprovalView::new(prompt, move |p, answer| {
                                core.answer_tunnel(&row, p, answer)
                            })
                        })
                    });
                    self.approvals.insert(key, surface);
                }
                self.catalog = Some(catalog);
            }
            Err(error) => {
                self.catalog = None;
                self.load_error = Some(error);
                self.approvals.clear();
            }
        }
        cx.notify();
    }
    fn edit(&mut self, original: Option<TunnelRule>, window: &mut Window, cx: &mut Context<Self>) {
        self.open_form(original, None, window, cx);
    }
    /// Opens the editor of a new rule holding `draft`, once the rules have been read; an editor already open is left as it is.
    fn edit_draft(&mut self, draft: TunnelRule, window: &mut Window, cx: &mut Context<Self>) {
        if self.form.is_some() {
            return;
        }
        if self.catalog.is_some() {
            return self.open_form(None, Some(draft), window, cx);
        }
        let core = self.core.clone();
        cx.spawn_in(window, async move |view, cx| {
            let catalog = cx
                .background_executor()
                .spawn(async move { core.tunnel_catalog() })
                .await;
            let _ = view.update_in(cx, |view, window, cx| {
                if view.catalog.is_none() {
                    view.loaded(catalog, cx);
                }
                if view.form.is_none() {
                    view.open_form(None, Some(draft), window, cx);
                }
            });
        })
        .detach();
    }
    fn open_form(
        &mut self,
        original: Option<TunnelRule>,
        draft: Option<TunnelRule>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(catalog) = &self.catalog else { return };
        if self.busy || !catalog.editable {
            return;
        }
        let f = match draft {
            Some(draft) => Form::prefilled(draft, &catalog.hosts, window, cx),
            None => Form::new(original, &catalog.hosts, window, cx),
        };
        self._kind = Some(f.watch_kind(cx));
        self.form = Some(f);
        self.error = None;
        cx.notify();
    }
    fn run(&mut self, change: Change, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.revision += 1;
        self.error = None;
        let editing = matches!(&change, Change::Save(..));
        let core = self.core.clone();
        let job = cx.background_executor().spawn(async move {
            let result = change.run(&core);
            (result, core.tunnel_catalog())
        });
        cx.spawn(async move |view, cx| {
            let (result, rows) = job.await;
            let _ = view.update(cx, |view, cx| {
                view.busy = false;
                view.revision += 1;
                match result {
                    Ok(()) if editing => {
                        view.form = None;
                        view._kind = None;
                    }
                    Ok(()) => {}
                    Err(error) => view.error = Some(error),
                }
                view.loaded(rows, cx);
            });
        })
        .detach();
        cx.notify();
    }
    /// Whether the editor is open with changes that are not saved.
    pub(crate) fn unsaved(&self, cx: &App) -> bool {
        self.form.as_ref().is_some_and(|form| !form.unchanged(cx))
    }

    /// Closes the editor, asking first when it holds changes that are not saved.
    fn close_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = &self.form else { return };
        if self.busy {
            return;
        }
        if form.unchanged(cx) {
            self.discard(cx);
            return;
        }
        let question = crate::quit::Question::discard();
        let answer = window.prompt(PromptLevel::Warning, question.title, question.detail.as_deref(), &question.answers, cx);
        cx.spawn(async move |view, cx| {
            if answer.await.ok() == Some(1) {
                let _ = view.update(cx, |view, cx| view.discard(cx));
            }
        })
        .detach();
    }
    fn discard(&mut self, cx: &mut Context<Self>) {
        self.form = None;
        self._kind = None;
        self.error = None;
        cx.notify();
    }
    fn submit(&mut self, cx: &mut Context<Self>) {
        let Some(form) = &self.form else { return };
        match form.read(cx) {
            Ok(rule) => self.run(Change::Save(form.original.clone(), rule), cx),
            Err(error) => {
                self.error = Some(error);
                cx.notify();
            }
        }
    }
    fn confirm_delete(&mut self, rule: TunnelRule, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        let answer=window.prompt(
            PromptLevel::Warning,
            &message("Delete {0}?", &[&rule.name]),
            Some(tr("This removes the saved tunnel rule. Already-running tunnels on other devices can be stopped there.")),
            &[tr("Cancel"), tr("Delete tunnel")],
            cx,
        );
        cx.spawn_in(window, async move |view, cx| {
            let confirmed = answer.await.ok() == Some(1);
            let _ = view.update(cx, |v, cx| {
                v.busy = false;
                if confirmed {
                    v.run(Change::Delete(rule), cx);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

/// Opens the Tunnels page's editor on a new rule holding `draft`, as a database's Create tunnel… does. Nothing is saved until the
/// person saves it.
pub(crate) fn create_tunnel(page: &AnyView, draft: TunnelRule, window: &mut Window, cx: &mut App) {
    if let Ok(document) = page.clone().downcast::<TunnelDocument>() {
        document.update(cx, |document, cx| document.edit_draft(draft, window, cx));
    }
}

fn prompt_id(p: &Prompt) -> &str {
    match p {
        Prompt::HostKey(p) => &p.id,
        Prompt::Authentication(p) => &p.id,
    }
}
fn endpoint(host: &str, port: u16) -> String {
    let port = if port == 0 {
        "auto".into()
    } else {
        port.to_string()
    };
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}


/// What a rule's edit or delete button says when the pointer rests on it: what it does, or that a running tunnel is stopped
/// first.
fn rule_action_tip(active: bool, action: &'static str) -> &'static str {
    if active {
        tr("Stop the tunnel before editing or deleting it.")
    } else {
        action
    }
}

#[cfg(test)]
mod tests {
    use super::rule_action_tip;

    #[test]
    fn a_running_tunnels_edit_and_delete_buttons_say_to_stop_it_first() {
        assert_eq!(rule_action_tip(false, "Edit tunnel"), "Edit tunnel");
        assert_eq!(rule_action_tip(false, "Delete tunnel"), "Delete tunnel");
        assert_eq!(rule_action_tip(true, "Edit tunnel"), "Stop the tunnel before editing or deleting it.");
        assert_eq!(rule_action_tip(true, "Delete tunnel"), "Stop the tunnel before editing or deleting it.");
    }
}
