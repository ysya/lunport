use crate::i18n::{message, tr};
use super::{terminal_chrome::missing_key, *};
use gpui::PathPromptOptions;

#[derive(Clone)]
struct RepairOrigin {
    tab: usize,
    host: String,
    attempt: u64,
    status: String,
}

impl RepairOrigin {
    fn matches(&self, tab: usize, host: &str, attempt: u64, status: &str) -> bool {
        self.tab == tab && self.host == host && self.attempt == attempt && self.status == status
    }

    fn is_current(&self, workspace: &Workspace) -> bool {
        workspace.shell(self.tab).is_some_and(|shell| {
            shell.ended
                && !shell.waiting()
                && self.matches(self.tab, &shell.host_id, shell.attempt, &shell.status)
        })
    }
}

impl Workspace {
    pub(super) fn repair_key(&mut self, tab: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Source::Owned { core, .. } = &self.source else {
            return;
        };
        let Some(shell) = self
            .shell(tab)
            .filter(|shell| shell.ended && !shell.waiting())
        else {
            return;
        };
        let Some((name, key_id)) = missing_key(&shell.status) else {
            return;
        };
        if self.repairing_key {
            return;
        }
        let (name, key_id) = (name.to_owned(), key_id.to_owned());
        let origin = RepairOrigin {
            tab,
            host: shell.host_id.clone(),
            attempt: shell.attempt,
            status: shell.status.clone(),
        };
        let core = core.clone();
        self.repairing_key = true;
        self.notice = None;
        cx.notify();
        cx.spawn_in(window, async move |view, cx| {
            let result = async {
                let review = {
                    let core = core.clone();
                    let host = origin.host.clone();
                    cx.background_executor()
                        .spawn(async move { core.review_key_repair(&host, &name, &key_id) })
                        .await?
                };
                let Some(review) = review else {
                    let _ = view.update_in(cx, |this, _, cx| {
                        if origin.is_current(this) {
                            crate::connections::open_in_library(crate::connections::Open::Keys, cx);
                        }
                    });
                    return Ok(false);
                };
                let expected = review.expected();
                let guidance = if let Some(jump) = review.jump_name() {
                    message("This key belongs to jump host {0}. Restore it for that host, then check whether this tab is ready.", &[&jump])
                } else if !review.can_assign() {
                    tr("Authentication is set by this host’s group. Once the expected key is restored through encrypted library sync, check whether this tab is ready.").into()
                } else if review.inherits_authentication() {
                    tr("Choosing a matching key sets authentication for this host only. Its group and other inherited settings stay as they are.").into()
                } else {
                    tr("The matching key will be saved for this host.").into()
                };
                let detail = message("Expected key: {0} ({1})\nFingerprint: {2}\n\n{3}", &[&expected.name, &expected.kind, &expected.fingerprint, &guidance]);
                let existing_label = review.matching.as_ref().map(|key| message("Use {0}", &[&key.name]));
                let buttons = if !review.can_assign() {
                    [tr("Cancel"), tr("Check readiness"), tr("View expected key")]
                } else if let Some(label) = existing_label.as_deref() {
                    [tr("Cancel"), label, tr("View expected key")]
                } else {
                    [tr("Cancel"), tr("Import matching key…"), tr("View expected key")]
                };
                let answer = view.update_in(cx, |this, window, cx| {
                    origin.is_current(this).then(|| window.prompt(
                        PromptLevel::Info,
                        &message("Repair SSH key for {0}", &[&review.host_name()]),
                        Some(&detail),
                        &buttons,
                        cx,
                    ))
                }).ok().flatten();
                let Some(answer) = answer else { return Ok(false) };
                let choice = answer.await.ok();
                if choice == Some(2) {
                    let _ = view.update_in(cx, |this, _, cx| {
                        if origin.is_current(this) {
                            crate::connections::open_in_library(
                                crate::connections::Open::Key(expected.id.clone()), cx,
                            );
                        }
                    });
                    return Ok(false);
                }
                let file = match choice {
                    Some(1) if review.can_assign() && review.matching.is_none() => {
                        let picker = view.update_in(cx, |this, _, cx| {
                            origin.is_current(this).then(|| cx.prompt_for_paths(PathPromptOptions {
                                files: true,
                                directories: false,
                                multiple: false,
                                prompt: Some(tr("Import matching OpenSSH private key").into()),
                            }))
                        }).ok().flatten();
                        let Some(picker) = picker else { return Ok(false) };
                        match picker.await {
                            Ok(Ok(Some(paths))) if paths.len() == 1 => paths.into_iter().next(),
                            Ok(Ok(_)) => return Ok(false),
                            _ => return Err(tr("Could not open the file picker.").into()),
                        }
                    }
                    Some(1) => None,
                    _ => return Ok(false),
                };
                if review.can_assign() && review.inherits_authentication() {
                    let confirm = view.update_in(cx, |this, window, cx| {
                        origin.is_current(this).then(|| window.prompt(
                            PromptLevel::Warning,
                            tr("Use matching key for this host only?"),
                            Some(tr("This host will use its own SSH key instead of the group’s key. Future changes to the group’s authentication will no longer apply to this host.")),
                            &[tr("Cancel"), tr("Use matching key")],
                            cx,
                        ))
                    }).ok().flatten();
                    let Some(confirm) = confirm else { return Ok(false) };
                    if confirm.await.ok() != Some(1) {
                        return Ok(false);
                    }
                }
                if !view.update_in(cx, |this, _, _| origin.is_current(this)).unwrap_or(false) {
                    return Ok(false);
                }
                let saved = {
                    let core = core.clone();
                    cx.background_executor()
                        .spawn(async move { core.apply_key_repair(&review, file.as_deref()) })
                        .await?
                };
                let retry = view.update_in(cx, |this, window, cx| {
                    origin.is_current(this).then(|| window.prompt(
                        PromptLevel::Info,
                        tr("Retry this terminal?"),
                        Some(tr("The saved SSH key is ready. Retrying opens a new shell in this tab and keeps the previous output.")),
                        &[tr("Close"), tr("Retry terminal")],
                        cx,
                    ))
                }).ok().flatten();
                if let Some(retry) = retry
                    && retry.await.ok() == Some(1)
                {
                    cx.background_executor()
                        .spawn(async move { core.check_repaired_host(&saved) })
                        .await?;
                    return Ok(true);
                }
                Ok(false)
            }.await;
            let _ = view.update_in(cx, |this, window, cx| {
                this.finish_key_repair(&origin, result, window, cx);
            });
        }).detach();
    }

    fn finish_key_repair(
        &mut self,
        origin: &RepairOrigin,
        result: Result<bool, String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.repairing_key = false;
        if origin.is_current(self) {
            match result {
                Ok(true) => self.reconnect_shell(origin.tab, window, cx),
                Err(error) => self.notice = Some(error),
                Ok(false) => {}
            }
        }
        cx.notify();
    }

    pub(super) fn smoke_key_repair(
        &mut self,
        first: usize,
        second: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let status = "web-1 needs key 0123456789abcdef0123456789abcdef on this device.";
        self.receive(first, 0, Event::Ended(status.into()), cx);
        self.receive(second, 0, Event::Ended(status.into()), cx);
        let origin = RepairOrigin {
            tab: first,
            host: "web-1".into(),
            attempt: 0,
            status: status.into(),
        };
        self.finish_key_repair(&origin, Ok(false), window, cx);
        self.finish_key_repair(&origin, Err("Synthetic repair failure".into()), window, cx);
        assert_eq!(self.shell(first).unwrap().attempt, 0);
        assert_eq!(self.shell(second).unwrap().attempt, 0);
        self.finish_key_repair(&origin, Ok(true), window, cx);
        assert_eq!(self.shell(first).unwrap().attempt, 1);
        assert_eq!(self.shell(second).unwrap().attempt, 0);
        self.finish_key_repair(&origin, Ok(true), window, cx);
        assert_eq!(self.shell(first).unwrap().attempt, 1);
        assert_eq!(self.shell(second).unwrap().attempt, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repair_is_for_the_same_host_and_attempt_in_the_same_tab() {
        let origin = RepairOrigin {
            tab: 4,
            host: "host-a".into(),
            attempt: 3,
            status: "Missing key".into(),
        };
        assert!(origin.matches(4, "host-a", 3, "Missing key"));
        assert!(!origin.matches(5, "host-a", 3, "Missing key"));
        assert!(!origin.matches(4, "host-b", 3, "Missing key"));
        assert!(!origin.matches(4, "host-a", 4, "Missing key"));
        assert!(!origin.matches(4, "host-a", 3, "Disconnected"));
    }
}
