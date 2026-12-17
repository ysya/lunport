//! The dialog that installs a key's public half on a saved host, as the web interface lays it out: the steps, the host, the
//! reviewed destination, and what the installation answered. Questions the host asks while it connects are answered in the dialog.
use crate::i18n::{message, tr};
use super::*;
use crate::approval::ApprovalView;
use gpui::Subscription;
use gpui_component::{
    checkbox::Checkbox,
    select::{Select, SelectEvent, SelectItem, SelectState},
};
use lunport_service::desktop_core::{
    DeployOutcome, DeploymentResult, HostOperation, ReviewedDeployment, terminal::Prompt,
};
use std::time::Duration;

/// A saved host the public key can be installed on.
#[derive(Clone)]
struct HostChoice {
    title: SharedString,
    id: String,
}

impl SelectItem for HostChoice {
    type Value = String;
    fn title(&self) -> SharedString {
        self.title.clone()
    }
    fn value(&self) -> &String {
        &self.id
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Previewing,
    Running,
    Canceling,
}

pub(super) struct Deploy {
    key_id: String,
    hosts: Entity<SelectState<Vec<HostChoice>>>,
    phase: Phase,
    review: Option<Arc<ReviewedDeployment>>,
    authorized: bool,
    /// What the installation answered, and whether that is what was asked for.
    result: Option<(String, bool)>,
    error: Option<String>,
    running: Option<HostOperation>,
    /// The question the host asks while the installation connects.
    prompt: Option<(String, Entity<ApprovalView>)>,
    /// Counts the choices of host, so that a preview of a host no longer chosen is dropped.
    revision: u64,
    _chosen: Subscription,
}

impl Deploy {
    pub(super) fn busy(&self) -> bool {
        self.phase != Phase::Idle
    }

    /// Drops the preview and what followed it, cancelling a preview the core still holds.
    fn discard(&mut self) {
        self.revision += 1;
        if let Some(review) = self.review.take() {
            review.cancel();
        }
        self.authorized = false;
        self.result = None;
        self.error = None;
    }
}

/// What the installation answered, in the web interface's words, and whether the key is now installed.
fn deployment_message(result: &DeploymentResult) -> (String, bool) {
    let message = match result.outcome {
        DeployOutcome::Added => tr("Public key added to the remote account."),
        DeployOutcome::AlreadyPresent => {
            tr("This public key is already present. Existing restrictions were preserved.")
        }
        DeployOutcome::StalePreview => {
            tr("The reviewed destination, route, key, or workspace changed, or the preview expired. Refresh the preview and review it again.")
        }
        DeployOutcome::Denied => tr("Deployment was not authorized. Nothing was installed."),
        DeployOutcome::Canceled => {
            tr("Deployment canceled. If installation had started, the remote result may be unknown; review the account before trying again.")
        }
        DeployOutcome::TimedOut => {
            tr("Deployment timed out. The remote result may be unknown; review the account before trying again.")
        }
        DeployOutcome::AuthAbandoned => {
            tr("Authentication was not completed. No installation command was sent.")
        }
        DeployOutcome::HostKeyRefused => {
            tr("The server identity was not trusted or its confirmation expired. No installation command was sent.")
        }
        DeployOutcome::UnsupportedShell => {
            tr("A compatible POSIX shell and utilities are required. Remote Windows installation is not supported.")
        }
        DeployOutcome::RemoteFailed => {
            tr("The remote installer failed. Check the account's .ssh paths, permissions, and deployment lock before trying again.")
        }
        DeployOutcome::ConnectionFailed => {
            tr("The SSH connection could not be completed. No installation command was sent.")
        }
        DeployOutcome::Unknown => {
            tr("Installation could not be confirmed. Do not assume the key was installed; review the remote account before trying again.")
        }
    };
    let installed = matches!(
        result.outcome,
        DeployOutcome::Added | DeployOutcome::AlreadyPresent
    ) && result.audit_error.is_none();
    let suffix = if result.audit_error.is_some() {
        tr(" The session log could not be saved; this operation was not retried.")
    } else {
        ""
    };
    (format!("{message}{suffix}"), installed)
}

impl Connections {
    fn deploy(&mut self) -> Option<&mut Deploy> {
        match &mut self.keys.dialog {
            Some(KeyDialog::Deploy(deploy)) => Some(deploy),
            _ => None,
        }
    }

    /// Opens the dialog that installs the key `id`'s public half on a saved host.
    pub(super) fn deploy_key(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if self.keys.busy {
            return;
        }
        // A host that is not ready to connect cannot be chosen.
        let choices: Vec<HostChoice> = self
            .entries
            .as_ref()
            .and_then(|rows| rows.snapshot.as_ref())
            .map(|snapshot| {
                snapshot
                    .hosts
                    .iter()
                    .filter(|host| host.ready)
                    .map(|host| HostChoice {
                        title: format!("{} — {}", host.draft.alias, host.effective_address).into(),
                        id: host.id.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let hosts = cx.new(|cx| SelectState::new(choices, None, window, cx));
        let chosen = cx.subscribe(&hosts, |this, _, _: &SelectEvent<Vec<HostChoice>>, cx| {
            if let Some(deploy) = this.deploy()
                && !deploy.busy()
            {
                deploy.discard();
                cx.notify();
            }
        });
        self.keys.dialog = Some(KeyDialog::Deploy(Box::new(Deploy {
            key_id: id.to_owned(),
            hosts,
            phase: Phase::Idle,
            review: None,
            authorized: false,
            result: None,
            error: None,
            running: None,
            prompt: None,
            revision: 0,
            _chosen: chosen,
        })));
        cx.notify();
    }

    /// Asks the core what installing the key on the chosen host would change.
    fn preview_deployment(&mut self, cx: &mut Context<Self>) {
        let core = self.key_library(cx).map(|(core, _)| core);
        let host = self
            .deploy()
            .and_then(|deploy| deploy.hosts.read(cx).selected_value().cloned());
        let host = host.and_then(|id| {
            let snapshot = self.entries.as_ref()?.snapshot.as_ref()?;
            snapshot.hosts.iter().find(|host| host.id == id).cloned()
        });
        let key_id = self
            .deploy()
            .map(|deploy| deploy.key_id.clone())
            .unwrap_or_default();
        let key = self.key_summary(&key_id);
        let Some(deploy) = self.deploy().filter(|deploy| !deploy.busy()) else {
            return;
        };
        let Some(host) = host else {
            return;
        };
        deploy.discard();
        let (Some(core), Some(key)) = (core, key) else {
            deploy.error =
                Some("A public preview is unavailable. Refresh the workspace and check the saved host and key.".into());
            cx.notify();
            return;
        };
        deploy.phase = Phase::Previewing;
        let revision = deploy.revision;
        let work = cx
            .background_executor()
            .spawn(async move { core.preview_public_key(&host, &key) });
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |view, cx| {
                let Some(deploy) = view.deploy().filter(|deploy| deploy.revision == revision) else {
                    // The dialog closed or another host was chosen while the preview was made.
                    if let Ok(review) = result {
                        review.cancel();
                    }
                    return;
                };
                deploy.phase = Phase::Idle;
                match result {
                    Ok(review) => deploy.review = Some(Arc::new(review)),
                    Err(_) => {
                        deploy.error = Some(
                            "A public preview is unavailable. Refresh the workspace and check the saved host and key."
                                .into(),
                        )
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Installs the reviewed public key, answering in the dialog what the host asks while it connects.
    fn confirm_deployment(&mut self, cx: &mut Context<Self>) {
        let Some(core) = self.key_library(cx).map(|(core, _)| core) else {
            return;
        };
        let Some(deploy) = self.deploy() else {
            return;
        };
        let Some(review) = deploy
            .review
            .clone()
            .filter(|_| deploy.authorized && !deploy.busy())
        else {
            return;
        };
        if deploy.result.is_some() || deploy.error.is_some() {
            return;
        }
        let operation = review.operation.clone();
        deploy.phase = Phase::Running;
        deploy.running = Some(operation);
        let revision = deploy.revision;
        let work = cx
            .background_executor()
            .spawn(async move { core.confirm_public_key(&review, true) });
        // The host's questions arrive while the installation runs.
        cx.spawn(async move |view, cx| {
            loop {
                let live = view
                    .update(cx, |view, cx| {
                        let Some(deploy) =
                            view.deploy().filter(|deploy| deploy.revision == revision)
                        else {
                            return false;
                        };
                        let Some(operation) = deploy.running.clone() else {
                            return false;
                        };
                        match operation.prompt() {
                            Some(prompt) => {
                                let id = match &prompt {
                                    Prompt::HostKey(request) => request.id.clone(),
                                    Prompt::Authentication(request) => request.id.clone(),
                                };
                                if !deploy.prompt.as_ref().is_some_and(|shown| shown.0 == id) {
                                    let answer = operation.clone();
                                    let approval = cx.new(|_| {
                                        ApprovalView::new(prompt, move |prompt, value| {
                                            answer.answer(prompt, value)
                                        })
                                    });
                                    if let Some(deploy) = view.deploy() {
                                        deploy.prompt = Some((id, approval));
                                    }
                                    cx.notify();
                                }
                            }
                            None => {
                                if deploy.prompt.take().is_some() {
                                    cx.notify();
                                }
                            }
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
            let _ = view.update(cx, |view, cx| {
                let Some(deploy) = view.deploy().filter(|deploy| deploy.revision == revision) else {
                    return;
                };
                deploy.phase = Phase::Idle;
                deploy.running = None;
                deploy.prompt = None;
                deploy.authorized = false;
                match result {
                    Ok(result) => deploy.result = Some(deployment_message(&result)),
                    Err(_) => {
                        deploy.error = Some(
                            tr("The deployment result could not be received. Installation may have started; inspect the remote account before trying again.")
                                .into(),
                        )
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn cancel_deployment(&mut self, cx: &mut Context<Self>) {
        let Some(deploy) = self
            .deploy()
            .filter(|deploy| deploy.phase == Phase::Running)
        else {
            return;
        };
        if let Some(operation) = &deploy.running {
            operation.cancel();
        }
        if let Some(review) = &deploy.review {
            review.cancel();
        }
        deploy.phase = Phase::Canceling;
        cx.notify();
    }

    pub(super) fn deploy_dialog(
        &self,
        deploy: &Deploy,
        _: &Entries,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let theme = cx.theme();
        let (muted, border, warning, danger) = (
            theme.muted_foreground,
            theme.border,
            theme.warning,
            theme.danger,
        );
        let family = ui::mono(cx);
        let busy = deploy.busy();
        let running = matches!(deploy.phase, Phase::Running | Phase::Canceling);
        let preview = deploy.review.as_ref().map(|review| review.preview());
        let step = if deploy.result.is_some() {
            2
        } else if preview.is_some() {
            1
        } else {
            0
        };
        let small = |text: SharedString| div().text_size(rems(0.75)).text_color(muted).child(text);
        let mut body = ui::dialog_body("key-deploy-body")
            .child(steps(
                &[tr("Target"), tr("Review"), tr("Result")],
                step,
                deploy.result.is_some(),
                cx,
            ))
            .child(ui::field(
                tr("Saved target"),
                ui::field_size(Select::new(&deploy.hosts).placeholder(tr("Choose a saved host")))
                    .disabled(busy),
            ))
            .child(
                div().flex().child(
                    ui::button(
                        "preview-key-deployment",
                        None,
                        if deploy.phase == Phase::Previewing {
                            tr("Loading preview…")
                        } else if preview.is_some() {
                            tr("Refresh preview")
                        } else {
                            tr("Preview deployment")
                        },
                    )
                    .outline()
                    .disabled(busy || deploy.hosts.read(cx).selected_value().is_none())
                    .on_click(cx.listener(|this, _, _, cx| this.preview_deployment(cx))),
                ),
            );
        if let Some(preview) = preview {
            body = body.child(
                div()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(rems(0.75))
                    .p(rems(0.75))
                    .border_1()
                    .border_color(border)
                    .rounded(rems(0.4))
                    .child(div().child(small(tr("Effective destination").into())).child(
                        div().font_family(family.clone()).text_size(rems(0.875)).child(format!(
                            "{}@{}:{}",
                            preview.user, preview.hostname, preview.port
                        )),
                    ))
                    .child(
                        div()
                            .child(small(message("{0} · Public-key fingerprint", &[&preview.key_name]).into()))
                            .child(
                                div()
                                    .font_family(family.clone())
                                    .text_size(rems(0.75))
                                    .child(preview.fingerprint.clone()),
                            ),
                    )
                    .child(
                        div().child(small(tr("Connection route").into())).child(
                            div().flex().flex_col().gap(rems(0.25)).text_size(rems(0.75)).children(
                                preview
                                    .route
                                    .iter()
                                    .enumerate()
                                    .map(|(index, hop)| div().child(format!("{}. {hop}", index + 1))),
                            ),
                        ),
                    )
                    .child(small(
                        tr("Writes only this public key to ~/.ssh/authorized_keys. Existing entries and key restrictions are preserved. Saved host authentication settings and AI Access permissions remain unchanged.")
                            .into(),
                    )),
            );
        }
        let text = |content: SharedString| {
            div()
                .text_size(rems(0.875))
                .line_height(relative(1.43))
                .child(content)
        };
        let mut footer = div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(rems(0.75))
            .px(rems(1.5))
            .py(rems(1.))
            .border_t_1()
            .border_color(border);
        if preview.is_some() && deploy.result.is_none() && deploy.error.is_none() {
            let authorized = deploy.authorized;
            footer = footer.child(
                div()
                    .id("authorize-key-deployment")
                    .flex()
                    .items_start()
                    .gap(rems(0.5))
                    .when(!busy, |row| {
                        row.cursor_pointer().on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            if let Some(deploy) = this.deploy().filter(|deploy| !deploy.busy()) {
                                deploy.authorized = !deploy.authorized;
                                cx.notify();
                            }
                        }))
                    })
                    .child(
                        Checkbox::new("authorize-key-deployment-box")
                            .checked(authorized)
                            .disabled(busy)
                            .mt(rems(0.15)),
                    )
                    .child(text(
                        tr("I am authorized to install this public key on the account and destination shown above.").into(),
                    )),
            );
        }
        if running {
            footer = footer.child(text(
                if deploy.phase == Phase::Canceling {
                    tr("Canceling the connection and remote operation…")
                } else {
                    tr("Connecting and installing… Authentication or server identity questions appear here.")
                }
                .into(),
            ));
        }
        if let Some((_, view)) = &deploy.prompt {
            footer = footer.child(view.clone());
        }
        if let Some((message, installed)) = &deploy.result {
            footer = footer.child(
                text(message.clone().into()).when(!installed, |line| line.text_color(warning)),
            );
        }
        if let Some(error) = &deploy.error {
            footer = footer.child(text(error.clone().into()).text_color(danger));
        }
        let mut buttons = div().flex().flex_wrap().justify_end().gap(rems(0.5));
        if running {
            buttons = buttons.child(
                ui::button(
                    "cancel-key-deployment",
                    None,
                    if deploy.phase == Phase::Canceling {
                        tr("Canceling…")
                    } else {
                        tr("Cancel deployment")
                    },
                )
                .outline()
                .disabled(deploy.phase == Phase::Canceling)
                .on_click(cx.listener(|this, _, _, cx| this.cancel_deployment(cx))),
            );
        } else {
            buttons = buttons
                .child(
                    ui::button("close-key-deployment", None, tr("Close"))
                        .outline()
                        .disabled(busy)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.close_key_dialog(window, cx)),
                        ),
                )
                .child(
                    ui::button("confirm-key-deployment", None, tr("Confirm deployment"))
                        .primary()
                        .disabled(
                            busy || preview.is_none()
                                || !deploy.authorized
                                || deploy.result.is_some()
                                || deploy.error.is_some(),
                        )
                        .on_click(cx.listener(|this, _, _, cx| this.confirm_deployment(cx))),
                );
        }
        footer = footer.child(buttons);
        vec![
            ui::dialog_header(
                tr("Deploy public key"),
                Some(tr("Install a public key in a saved host's remote account. The account must have a POSIX shell and standard POSIX utilities. Remote Windows installation is unsupported; Windows clients can deploy to POSIX hosts.").into()),
                cx,
            )
            .into_any_element(),
            body.into_any_element(),
            footer.into_any_element(),
            dialogs::close_button("close-key-deploy", busy, cx),
        ]
    }
}

/// The numbered steps of a task, the current one filled with the primary colour and those done ticked.
fn steps(labels: &[&'static str], current: usize, complete: bool, cx: &App) -> Div {
    let theme = cx.theme();
    let (muted, foreground, border, primary, on_primary, card) = (
        theme.muted_foreground,
        theme.foreground,
        theme.border,
        theme.primary,
        theme.primary_foreground,
        theme.group_box,
    );
    let last = labels.len().saturating_sub(1);
    div()
        .flex()
        .gap(rems(1.))
        .pt(rems(0.25))
        .pb(rems(0.5))
        .children(labels.iter().enumerate().map(|(index, label)| {
            let done = complete || index < current;
            let now = !complete && index == current;
            let number = div()
                .size(rems(1.7))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .border_1()
                .rounded_full()
                .text_size(rems(0.75))
                .map(|number| {
                    if now {
                        number
                            .border_color(primary)
                            .bg(primary)
                            .text_color(on_primary)
                    } else if done {
                        number
                            .border_color(ui::mix(primary, border, 0.3))
                            .bg(ui::mix(primary, card, 0.06))
                            .text_color(primary)
                    } else {
                        number.border_color(border)
                    }
                })
                .child(if done {
                    ui::icon("check").size(rems(0.875)).into_any_element()
                } else {
                    (index + 1).to_string().into_any_element()
                });
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .gap(rems(0.55))
                .text_size(rems(0.8))
                .text_color(if now { foreground } else { muted })
                .when(now, |step| step.font_weight(FontWeight::MEDIUM))
                .child(number)
                .child(div().flex_none().child(*label))
                .when(index != last, |step| {
                    step.child(
                        div()
                            .ml(rems(0.3))
                            .h(px(1.))
                            .min_w(rems(0.5))
                            .flex_1()
                            .bg(border),
                    )
                })
        }))
}
