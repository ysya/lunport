use crate::i18n::{message, tr};
use super::layout::{action, actions};
use super::*;
use crate::approval::ApprovalView;
use gpui::PromptLevel;
use lunport_service::desktop_core::{HostOperation, terminal::Prompt};
use std::time::Duration;
pub(super) struct SshActions {
    running: Option<HostOperation>,
    prompt: Option<(String, Entity<ApprovalView>)>,
    note: Option<String>,
    sequence: u64,
}
impl SshActions {
    pub(super) fn new() -> Self {
        Self {
            running: None,
            prompt: None,
            note: None,
            sequence: 0,
        }
    }
    fn cancel(&self) {
        if let Some(op) = &self.running {
            op.cancel();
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
        action("verify-server-key", tr("Verify server fingerprint…"))
            .disabled(self.saving || !self.unchanged(cx))
            .on_click(cx.listener(|v, _, w, cx| v.verify_host(w, cx)))
    }

    /// A running operation's question, the way to cancel it and what it last said, added to `form`.
    pub(super) fn ssh_status(&self, mut form: Div, cx: &mut Context<Self>) -> Div {
        if let Some((_, view)) = &self.ssh.prompt {
            form = form.child(view.clone());
        }
        if self.ssh.running.is_some() {
            form = form.child(
                actions().child(
                    action("cancel-host-operation", tr("Cancel operation")).on_click(cx.listener(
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
        let details = message("Check {0}:{1} through its saved SSH route. Review any server identity prompt against its trusted fingerprint.", &[&h.effective_address, &h.effective_port]);
        self.ask(
            tr("Verify this SSH server?"),
            &details,
            tr("Verify"),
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
            &[tr("Cancel"), label],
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
