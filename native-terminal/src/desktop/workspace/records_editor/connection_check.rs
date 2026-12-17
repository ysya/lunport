//! Whether the saved host can be reached from this computer. Login and trust are checked elsewhere.
use crate::i18n::tr;
use super::layout::{action, actions};
use super::*;
use lunport_service::desktop_core::ConnectionCheck;

#[derive(Default)]
pub(super) struct ConnectionChecks {
    pub(super) busy: bool,
    pub(super) outcome: Option<ConnectionCheck>,
    pub(super) error: Option<String>,
}

impl RecordsEditor {
    /// The check's explanation, its button and what it last found, added to `form`.
    pub(super) fn connection_check_controls(&self, form: Div, cx: &mut Context<Self>) -> Div {
        let Edit::Host(host) = &self.edit else {
            return form;
        };
        let (muted, danger) = (cx.theme().muted_foreground, cx.theme().danger);
        let label = if self.check.busy {
            tr("Checking…")
        } else if host.route.is_some() {
            tr("Check through IAP")
        } else {
            tr("Check port")
        };
        let mut section = form
            .child(ui::hint(host.check_description(), cx))
            .child(
                actions().child(
                    action("check-host-connection", label)
                        .disabled(self.check.busy || host.group_error.is_some())
                        .on_click(cx.listener(|view, _, _, cx| view.check_connection(cx))),
                ),
            );
        if let Some(found) = &self.check.outcome {
            section = section
                .child(
                    div()
                        .text_size(rems(0.875))
                        .when(!found.reachable, |d| d.text_color(muted))
                        .child(found.label.clone()),
                )
                .child(ui::hint(found.summary(), cx));
            if found.via_jump {
                section = section.child(ui::hint(
                    tr("Use “Verify server fingerprint…” in this editor to check through the configured jump route."),
                    cx,
                ));
            }
        }
        if let Some(error) = &self.check.error {
            section = section.child(
                div()
                    .text_size(rems(0.75))
                    .text_color(danger)
                    .child(error.clone()),
            );
        }
        section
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
