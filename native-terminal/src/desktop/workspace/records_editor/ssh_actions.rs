use super::layout::{action, actions};
use super::*;
use crate::approval::ApprovalView;
use gpui::PromptLevel;
use lunport_service::desktop_core::{
    DeployOutcome, DeploymentResult, HostOperation, ReviewedDeployment, terminal::Prompt,
};
use std::time::Duration;
pub(super) struct SshActions {
    hosts: Vec<EditableHost>,
    select: Option<Choices<String>>,
    _selected: Option<gpui::Subscription>,
    review: Option<Arc<ReviewedDeployment>>,
    running: Option<HostOperation>,
    prompt: Option<(String, Entity<ApprovalView>)>,
    note: Option<String>,
    sequence: u64,
}
impl SshActions {
    pub(super) fn new(
        edit: &Edit,
        snapshot: &LibrarySnapshot,
        w: &mut Window,
        cx: &mut Context<RecordsEditor>,
    ) -> Self {
        let select = matches!(edit, Edit::Key(_)).then(|| {
            choices(
                snapshot.hosts.iter().filter(|h| h.ready).map(|h| {
                    (
                        format!(
                            "{} · {}:{}",
                            h.draft.alias, h.effective_address, h.effective_port
                        ),
                        h.id.clone(),
                    )
                }),
                None,
                w,
                cx,
            )
        });
        let selected = select
            .as_ref()
            .map(|s| cx.observe(s, |_, _, cx| cx.notify()));
        Self {
            hosts: snapshot.hosts.clone(),
            select,
            _selected: selected,
            review: None,
            running: None,
            prompt: None,
            note: None,
            sequence: 0,
        }
    }
    fn selected(&self, cx: &App) -> Option<&EditableHost> {
        let id = self.select.as_ref()?.read(cx).selected_value()?;
        self.hosts.iter().find(|h| &h.id == id)
    }
    fn cancel(&self) {
        if let Some(op) = &self.running {
            op.cancel();
        }
        if let Some(r) = &self.review {
            r.cancel();
        }
    }
}
impl Drop for SshActions {
    fn drop(&mut self) {
        self.cancel();
    }
}
impl RecordsEditor {
    /// A saved host's fingerprint is verified as it is saved, so the button waits for unsaved changes to be saved or dropped.
    pub(super) fn verify_button(&self, cx: &mut Context<Self>) -> Button {
        action("verify-server-key", "Verify server fingerprint…")
            .disabled(self.saving || !self.unchanged(cx))
            .on_click(cx.listener(|v, _, w, cx| v.verify_host(w, cx)))
    }

    pub(super) fn delete_key_button(&self, cx: &mut Context<Self>) -> Button {
        action("delete-record-key", "Delete SSH key…")
            .disabled(self.saving)
            .on_click(cx.listener(|v, _, w, cx| v.review_delete(w, cx)))
    }

    /// Where the saved key's public half is installed on a saved host: the host, the preview of what will change, and the
    /// operation's progress.
    pub(super) fn deployment_box(&self, cx: &mut Context<Self>) -> Option<Div> {
        let Edit::Key(key) = &self.edit else {
            return None;
        };
        let select = self.ssh.select.as_ref()?;
        let selected = self.ssh.selected(cx);
        let mut form = ui::form_box("Deploy to a host", cx)
            .child(ui::hint(
                "Install this key's public half on a saved host, so that the host accepts the key.",
                cx,
            ))
            .child(ui::field_size(Select::new(select)).disabled(self.saving))
            .child(
                actions().child(
                    action("preview-key-deployment", "Preview deployment")
                        .disabled(self.saving || selected.is_none() || !key.available)
                        .on_click(cx.listener(|v, _, _, cx| v.preview_key(cx))),
                ),
            );
        if let Some(r) = self
            .ssh
            .review
            .as_ref()
            .filter(|r| selected.is_some_and(|h| h.id == r.preview().host_id))
        {
            let p = r.preview();
            let line = |text: String| {
                div()
                    .font_family(ui::mono(cx))
                    .text_size(rems(0.75))
                    .child(text)
            };
            form = form
                .child(line(format!(
                    "{}@{}:{} · {}",
                    p.user, p.hostname, p.port, p.alias
                )))
                .child(line(format!("{} · {}", p.key_name, p.fingerprint)))
                .child(line(p.route.join(" → ")))
                .child(
                    actions().child(
                        Button::new("confirm-key-deployment")
                            .primary()
                            .small()
                            .label("Install public key…")
                            .disabled(self.saving)
                            .on_click(cx.listener(|v, _, w, cx| v.confirm_deployment(w, cx))),
                    ),
                );
        }
        Some(self.ssh_status(form, cx))
    }

    /// A running operation's question, the way to cancel it and what it last said, added to `form`.
    pub(super) fn ssh_status(&self, mut form: Div, cx: &mut Context<Self>) -> Div {
        if let Some((_, view)) = &self.ssh.prompt {
            form = form.child(view.clone());
        }
        if self.ssh.running.is_some() {
            form = form.child(
                actions().child(
                    action("cancel-host-operation", "Cancel operation").on_click(cx.listener(
                        |v, _, _, cx| {
                            v.ssh.cancel();
                            cx.notify();
                        },
                    )),
                ),
            );
        }
        if let Some(note) = &self.ssh.note {
            form = form.child(ui::hint(note.clone(), cx));
        }
        form
    }
    fn verify_host(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Edit::Host(h) = &self.edit else {
            return;
        };
        let host = h.clone();
        let details = format!(
            "Check {}:{} through its saved SSH route. Review any server identity prompt against its trusted fingerprint.",
            h.effective_address, h.effective_port
        );
        self.ask(
            "Verify this SSH server?",
            &details,
            "Verify",
            w,
            cx,
            move |v, cx| {
                let core = v.core.clone();
                let op = HostOperation::new();
                let job = op.clone();
                v.run_host_operation(op, cx, move || core.verify_saved_fingerprint(&host, &job))
            },
        );
    }
    pub(super) fn ask(
        &mut self,
        title: &str,
        details: &str,
        label: &str,
        w: &mut Window,
        cx: &mut Context<Self>,
        proceed: impl FnOnce(&mut Self, &mut Context<Self>) + 'static,
    ) {
        if self.saving {
            return;
        }
        self.saving = true;
        let answer = w.prompt(
            PromptLevel::Warning,
            title,
            Some(details),
            &["Cancel", label],
            cx,
        );
        cx.spawn(async move |view, cx| {
            let yes = answer.await.ok() == Some(1);
            let _ = view.update(cx, |v, cx| {
                v.saving = false;
                if yes {
                    proceed(v, cx);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn review_delete(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Edit::Key(key) = &self.edit else {
            return;
        };
        if self.saving {
            return;
        }
        let name = key.name.clone();
        let fingerprint = key.fingerprint.clone();
        let deletion_core = self.core.clone();
        let key = key.clone();
        let core = self.core.clone();
        self.saving = true;
        self.error = None;
        let work = cx
            .background_executor()
            .spawn(async move { core.review_key_deletion(&key) });
        cx.spawn_in(w,async move|view,cx|{
            let review = match work.await {
                Ok(review) => review,
                Err(error) => {
                    let _ = view.update(cx, |view, cx| view.finish_action(Some(Err(error)), cx));
                    return;
                }
            };
            let known = !review.affected_hosts.is_empty() || !review.affected_groups.is_empty();
            let buttons: &[&str] = if known {
                &["Cancel", "Force delete key"]
            } else {
                &["Cancel", "Delete key", "Force delete despite other references"]
            };
            let details = format!(
                "{} · {}\nHosts using this key: {}\nGroups using this key: {}\n{}",
                name, fingerprint, listed(&review.affected_hosts), listed(&review.affected_groups),
                "Forced deletion can leave hosts and groups in other libraries without a usable key."
            );
            let Ok(answer) = cx.update(|w, cx| {
                w.prompt(PromptLevel::Warning, "Delete this SSH key from the library?", Some(&details), buttons, cx)
            }) else {return};
            let chosen = answer.await.ok().unwrap_or(0);
            let result = if chosen > 0 {
                let force = known || chosen == 2;
                Some(cx.background_executor().spawn(async move {
                    deletion_core.delete_reviewed_key(&review, force)
                }).await)
            } else {None};
            let _ = view.update(cx, |view, cx| view.finish_action(result, cx));
        }).detach();
        cx.notify();
    }
    fn preview_key(&mut self, cx: &mut Context<Self>) {
        let Edit::Key(key) = &self.edit else {
            return;
        };
        let Some(host) = self.ssh.selected(cx).cloned() else {
            return;
        };
        if self.saving {
            return;
        }
        self.saving = true;
        self.ssh.review = None;
        self.ssh.note = None;
        self.error = None;
        let core = self.core.clone();
        let key = key.clone();
        let work = cx
            .background_executor()
            .spawn(async move { core.preview_public_key(&host, &key) });
        cx.spawn(async move |v, cx| {
            let result = work.await;
            let _ = v.update(cx, |v, cx| {
                v.saving = false;
                match result {
                    Ok(r) => v.ssh.review = Some(Arc::new(r)),
                    Err(e) => v.error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn confirm_deployment(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some(review) = self.ssh.review.clone() else {
            return;
        };
        let p = review.preview();
        if !self.ssh.selected(cx).is_some_and(|h| h.id == p.host_id) {
            return;
        }
        let details = format!(
            "Authorize installing {} ({}) in ~/.ssh/authorized_keys for {}@{}:{} on a POSIX host.\nRoute: {}",
            p.key_name,
            p.fingerprint,
            p.user,
            p.hostname,
            p.port,
            p.route.join(" → ")
        );
        self.ask(
            "Install this public key?",
            &details,
            "Authorize installation",
            w,
            cx,
            move |v, cx| {
                let core = v.core.clone();
                v.run_host_operation(review.operation.clone(), cx, move || {
                    core.confirm_public_key(&review, true).map(result_message)
                });
            },
        );
    }
    fn run_host_operation(
        &mut self,
        op: HostOperation,
        cx: &mut Context<Self>,
        run: impl FnOnce() -> Result<String, String> + Send + 'static,
    ) {
        self.saving = true;
        self.ssh.note = None;
        self.error = None;
        self.ssh.running = Some(op);
        self.ssh.sequence += 1;
        let seq = self.ssh.sequence;
        let work = cx.background_executor().spawn(async move { run() });
        cx.spawn(async move |view, cx| {
            loop {
                let live = view
                    .update(cx, |v, cx| {
                        let Some(op) = v.ssh.running.as_ref().filter(|_| seq == v.ssh.sequence)
                        else {
                            return false;
                        };
                        if let Some(p) = op.prompt() {
                            let id = match &p {
                                Prompt::HostKey(r) => r.id.clone(),
                                Prompt::Authentication(r) => r.id.clone(),
                            };
                            if !v.ssh.prompt.as_ref().is_some_and(|p| p.0 == id) {
                                let op = op.clone();
                                v.ssh.prompt = Some((
                                    id,
                                    cx.new(|_| ApprovalView::new(p, move |p, a| op.answer(p, a))),
                                ));
                                cx.notify();
                            }
                        } else if v.ssh.prompt.take().is_some() {
                            cx.notify();
                        }
                        true
                    })
                    .unwrap_or(false);
                if !live {
                    break;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(40))
                    .await;
            }
        })
        .detach();
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |v, cx| {
                v.saving = false;
                v.ssh.running = None;
                v.ssh.review = None;
                v.ssh.prompt = None;
                match result {
                    Ok(s) => v.ssh.note = Some(s),
                    Err(e) => v.error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}
fn listed(v: &[String]) -> String {
    if v.is_empty() {
        "none shown".into()
    } else {
        v.join(", ")
    }
}
fn result_message(result: DeploymentResult) -> String {
    let message = match result.outcome {
        DeployOutcome::Added => "Public key installed.",
        DeployOutcome::AlreadyPresent => "Public key already present.",
        DeployOutcome::StalePreview => "The preview changed or expired. Review the target again.",
        DeployOutcome::Denied => "Deployment was not authorized.",
        DeployOutcome::Canceled => {
            "Deployment cancelled. Inspect the remote account before retrying."
        }
        DeployOutcome::TimedOut => {
            "Deployment timed out. Inspect the remote account before retrying."
        }
        DeployOutcome::AuthAbandoned => "Authentication was not completed.",
        DeployOutcome::HostKeyRefused => "The server identity was declined.",
        DeployOutcome::UnsupportedShell => "The remote account requires a POSIX shell.",
        DeployOutcome::RemoteFailed => "The remote installation failed.",
        DeployOutcome::ConnectionFailed => "Could not connect to the reviewed destination.",
        DeployOutcome::Unknown => {
            "The installation outcome is unknown. Inspect the remote account before retrying."
        }
    };
    if result.audit_error.is_some() {
        format!("{message} The audit entry could not be saved.")
    } else {
        message.to_owned()
    }
}
