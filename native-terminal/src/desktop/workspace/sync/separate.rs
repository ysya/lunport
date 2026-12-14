//! A confirmed server or account change is applied after a full desktop restart.
use super::*;
use lunport_service::desktop_core::workspace_change::WorkspaceReview;

impl SyncDocument {
    /// Opening an empty library for another account on this server, or for the server the settings name.
    pub(super) fn separate_controls(
        &mut self,
        mut area: gpui::Div,
        status: &Status,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let Some(service) = status.service.as_ref() else {
            return area;
        };
        let busy = self.busy() || status.login_pending || status.syncing;
        let login = self.browser.is_some() || status.login_pending;
        let changed = self.server_changed(status, cx);
        // Only a library signed out of its account offers another account, as the web interface does.
        if status.configured && super::sign_in_offer(status) == Some(super::SignIn::Needed) && !login && !changed {
            let expected = status.clone();
            let origin = service.clone();
            area = area.child(
                div()
                    .flex()
                    .flex_col()
                    .items_start()
                    .gap(rems(0.5))
                    .child(text("To register a new account on this server, open an empty local library. Lunport restarts and open terminal sessions close.", true, cx))
                    .child(
                        ui::button("separate-account", None, "Use a separate account…")
                            .outline()
                            .disabled(busy)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.review_workspace(expected.clone(), origin.clone(), window, cx)
                            })),
                    ),
            );
        }
        if changed {
            let expected = status.clone();
            let origin = self.new_origin(cx).unwrap_or_default();
            area = area.child(
                div()
                    .flex()
                    .flex_col()
                    .items_start()
                    .gap(rems(0.5))
                    .child(text("Changing servers restarts Lunport and opens an empty local library. Open terminal sessions will close.", true, cx))
                    .child(
                        ui::button("change-server", None, "Change server…")
                            .primary()
                            .disabled(busy || login || origin.is_empty())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                let origin = view.new_origin(cx).unwrap_or_default();
                                if expected.service.as_ref() == Some(&origin) {
                                    view.set_error("Enter a different server origin.", true);
                                    cx.notify();
                                } else {
                                    view.review_workspace(expected.clone(), origin, window, cx);
                                }
                            })),
                    ),
            );
        }
        area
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
        cx.spawn_in(window, async move |view, cx| {
            let result = task.await;
            let _ = view.update_in(cx, |v, window, cx| {
                v.working = false;
                match result {
                    Ok(review) => {
                        let detail = format!(
                            "Lunport will restart and close open terminal sessions. The current library stays saved on this device, including its account and key files. The new library starts empty and does not reuse its credentials.\n\nServer: {}\nRetained: {} hosts · {} Groups · {} key references\n\nAfter restarting, sign in to the intended account. You can export host and Group settings from Saved workspaces and import them after review.",
                            review.service(),
                            review.hosts,
                            review.groups,
                            review.keys
                        );
                        v.confirm(
                            "Open a separate local library?",
                            &detail,
                            "Open separate library and restart",
                            window,
                            cx,
                            move |v, cx| v.change_workspace(review, cx),
                        );
                    }
                    Err(reason) => v.set_error(reason, false),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn change_workspace(&mut self, review: WorkspaceReview, cx: &mut Context<Self>) {
        if crate::connections::workspace_is_saving(cx) {
            self.set_error(
                "Wait for active queries and workspace saves to finish before restarting.",
                true,
            );
            cx.notify();
            return;
        }
        if let Err(reason) = crate::updates::begin_workspace_change(cx) {
            self.set_error(reason, false);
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
                    v.set_error(reason, false);
                    v.refresh(cx);
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }
}
