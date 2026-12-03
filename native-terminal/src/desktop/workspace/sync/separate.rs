//! A confirmed server or account change is applied after a full desktop restart.
use super::*;
use lunport_service::desktop_core::workspace_change::WorkspaceReview;

impl SyncDocument {
    pub(super) fn separate_controls(
        &mut self,
        mut form: gpui::Div,
        status: &Status,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let Some(service) = status.service.as_ref() else {
            return form;
        };
        let busy = self.busy() || status.login_pending || status.syncing;
        if status.configured {
            let expected = status.clone();
            let origin = service.clone();
            form = form.child(button(
                "separate-account",
                "Use a separate account…",
                busy,
                cx,
                move |v, w, cx| {
                    v.review_workspace(expected.clone(), origin.clone(), w, cx);
                },
            ));
        }
        if let Some(field) = &self.change_origin {
            let expected = status.clone();
            let field = field.clone();
            form = form
                .child("New HTTPS server origin")
                .child(Input::new(&field).disabled(busy))
                .child(button(
                    "review-new-server",
                    "Review new server…",
                    busy,
                    cx,
                    move |v, w, cx| {
                        let origin = field
                            .read(cx)
                            .value()
                            .trim()
                            .trim_end_matches('/')
                            .to_owned();
                        if expected.service.as_ref() == Some(&origin) {
                            v.error = Some("Enter a different server origin.".into());
                            cx.notify();
                        } else {
                            v.review_workspace(expected.clone(), origin, w, cx);
                        }
                    },
                ))
                .child(button(
                    "cancel-new-server",
                    "Cancel server change",
                    busy,
                    cx,
                    |v, _, cx| {
                        v.change_origin = None;
                        cx.notify();
                    },
                ));
        } else {
            form = form.child(button(
                "change-server",
                "Change server…",
                busy,
                cx,
                |v, w, cx| {
                    let field =
                        cx.new(|cx| InputState::new(w, cx).placeholder("https://sync.example.com"));
                    field.update(cx, |input, cx| input.focus(w, cx));
                    v.change_origin = Some(field);
                    cx.notify();
                },
            ));
        }
        form
    }

    fn review_workspace(
        &mut self,
        expected: Status,
        origin: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy() {
            return;
        }
        self.working = true;
        self.error = None;
        let core = self.core.clone();
        let task = cx
            .background_executor()
            .spawn(async move { core.review_separate_library(&expected, &origin) });
        cx.spawn_in(window, async move |view,cx| {
            let result = task.await;
            let _ = view.update_in(cx, |v,window,cx| {
                v.working = false;
                match result {
                    Ok(review) => {
                        let detail = format!("Open an empty library for {}. The current library stays saved on this device with {} hosts, {} groups and {} key references. Its credentials remain separate. Restarting closes sessions, SQL consoles and unsaved editors.",review.service(),review.hosts,review.groups,review.keys);
                        v.confirm("Open a separate local library?", &detail,"Open separate library and restart",window,cx,move |v,cx|v.change_workspace(review,cx));
                    }
                    Err(reason) => v.error = Some(reason),
                }
                cx.notify();
            });
        }).detach();
        cx.notify();
    }

    fn change_workspace(&mut self, review: WorkspaceReview, cx: &mut Context<Self>) {
        if crate::connections::workspace_is_saving(cx) {
            self.error =
                Some("Wait for active queries and workspace saves to finish before restarting.".into());
            cx.notify();
            return;
        }
        if let Err(reason) = crate::updates::begin_workspace_change(cx) {
            self.error = Some(reason);
            cx.notify();
            return;
        }
        self.working = true;
        let core = self.core.clone();
        let task = cx
            .background_executor()
            .spawn(async move { core.change_workspace_on_exit(review) });
        cx.spawn(async move |view, cx| match task.await {
            Ok(()) => {
                let _ = cx.update(|cx| cx.quit());
            }
            Err(reason) => {
                let _ = cx.update(crate::updates::cancel_workspace_change);
                let _ = view.update(cx, |v, cx| {
                    v.working = false;
                    v.error = Some(reason);
                    v.refresh(cx);
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }
}
