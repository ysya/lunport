//! Whether the saved host can be reached from this computer. Login and trust are checked elsewhere.
use super::*;
use lunport_service::desktop_core::ConnectionCheck;

#[derive(Default)]
pub(super) struct ConnectionChecks {
    pub(super) busy: bool,
    pub(super) outcome: Option<ConnectionCheck>,
    pub(super) error: Option<String>,
}

impl RecordsEditor {
    pub(super) fn connection_check_controls(
        &self,
        form: gpui::Div,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let Edit::Host(host) = &self.edit else {
            return form;
        };
        let colors = crate::settings::palette(cx);
        let note = |text: String| div().text_sm().text_color(rgb(colors.muted)).child(text);
        let label = if self.check.busy {
            "Checking…"
        } else if host.iap_route {
            "Check through IAP"
        } else {
            "Check port"
        };
        let mut section = div()
            .flex()
            .flex_col()
            .gap_1()
            .child("Connection check")
            .child(note(if host.iap_route {
                "Check whether this computer reaches the instance's port through IAP with its Google sign-in. Login and server identity are verified separately."
            } else {
                "Check whether the saved TCP port can be reached from this computer. Login and server identity are verified separately."
            }.into()))
            .child(
                Button::new("check-host-connection")
                    .label(label)
                    .disabled(self.check.busy)
                    .on_click(cx.listener(|view, _, _, cx| view.check_connection(cx))),
            );
        if let Some(found) = &self.check.outcome {
            section = section
                .child(
                    div()
                        .when(!found.reachable, |d| d.text_color(rgb(colors.muted)))
                        .child(found.label.clone()),
                )
                .child(note(found.summary()));
            if found.via_jump {
                section = section.child(note(
                    "Use “Verify server fingerprint…” to check through the configured jump route."
                        .into(),
                ));
            }
        }
        if let Some(error) = &self.check.error {
            section = section.child(
                div()
                    .text_sm()
                    .text_color(rgb(colors.error))
                    .child(error.clone()),
            );
        }
        form.child(section)
    }

    pub(super) fn check_connection(&mut self, cx: &mut Context<Self>) {
        let Edit::Host(host) = &self.edit else {
            return;
        };
        if self.check.busy {
            return;
        }
        self.check.busy = true;
        self.check.error = None;
        let core = self.core.clone();
        let runtime = self.runtime.clone();
        let host = host.clone();
        let work = cx
            .background_executor()
            .spawn(async move { core.check_host_connection(&runtime, &host) });
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |view, cx| {
                view.check.busy = false;
                match result {
                    Ok(found) => view.check.outcome = Some(found),
                    Err(error) => view.check.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}
