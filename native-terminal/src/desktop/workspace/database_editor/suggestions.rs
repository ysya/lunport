//! The entitlements the Google account may request in the project's PAM location, offered under a Cloud SQL grant check's
//! entitlements field: one press adds one.
use crate::i18n::tr;
use super::DatabaseEditor;
use gpui::{AnyElement, Context, ElementId, div, prelude::*, rems};
use gpui_component::{ActiveTheme, Disableable, Sizable, button::Button};
use lunport_service::desktop_core::{cloud::GoogleIdentity, database_editor::is_project_id};
use std::time::Duration;

/// A grant check lists eight entitlements at most, so none is offered once it has that many.
const MOST_ENTITLEMENTS: usize = 8;

#[derive(Default)]
pub(super) struct Suggestions {
    /// The project, sign-in and location the offered entitlements were read for.
    asked: Option<(String, GoogleIdentity, String)>,
    found: Vec<String>,
    /// The preview offers synthetic entitlements and never asks Google.
    fixture: bool,
}

impl DatabaseEditor {
    /// Reads what the account may request when the grant check is on and the project, account or location changed since the last read,
    /// once `delay` passed without another change.
    pub(super) fn suggest_entitlements(&mut self, delay: Duration, cx: &mut Context<Self>) {
        if self.suggestions.fixture {
            return;
        }
        let Some(wanted) = self
            .form
            .as_ref()
            .and_then(|form| form.grant_lookup(cx))
            .filter(|(project, _, _)| is_project_id(project))
        else {
            self.suggestions = Suggestions::default();
            return;
        };
        if self.suggestions.asked.as_ref() == Some(&wanted) {
            return;
        }
        self.suggestions = Suggestions { asked: Some(wanted.clone()), ..Default::default() };
        let core = self.core.clone();
        let asked = wanted.clone();
        cx.spawn(async move |editor, cx| {
            cx.background_executor().timer(delay).await;
            let current = editor.read_with(cx, |editor, _| editor.suggestions.asked.as_ref() == Some(&wanted));
            if !current.unwrap_or(false) {
                return;
            }
            let found = cx
                .background_executor()
                .spawn(async move { core.cloud_pam_suggestions(&asked.0, &asked.2, &asked.1) })
                .await;
            let _ = editor.update(cx, |editor, cx| {
                if editor.suggestions.asked.as_ref() == Some(&wanted) {
                    // Nothing is offered while Google has none to offer or cannot say.
                    editor.suggestions.found = found.unwrap_or_default();
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// "You may request:" with a button for each entitlement not listed yet; none while there is nothing to offer.
    pub(super) fn suggestions_element(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let listed = self.form.as_ref()?.entitlements(cx)?;
        if listed.len() >= MOST_ENTITLEMENTS {
            return None;
        }
        let offered: Vec<String> =
            self.suggestions.found.iter().filter(|id| !listed.contains(id)).cloned().collect();
        if offered.is_empty() {
            return None;
        }
        let busy = self.busy;
        Some(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(rems(0.375))
                .pt(rems(0.25))
                .text_size(rems(0.75))
                .text_color(cx.theme().muted_foreground)
                .child(tr("You may request:"))
                .children(offered.into_iter().enumerate().map(|(index, id)| {
                    Button::new(ElementId::NamedInteger("database-suggested-entitlement".into(), index as u64))
                        .xsmall()
                        .outline()
                        .label(id.clone())
                        .disabled(busy)
                        .on_click(cx.listener(move |editor, _, window, cx| {
                            if let Some(form) = &mut editor.form {
                                form.add_entitlement(&id, window, cx);
                            }
                            cx.notify();
                        }))
                }))
                .into_any_element(),
        )
    }

    /// Offers `found` as what the account may request, for the preview.
    #[cfg(debug_assertions)]
    pub(super) fn preview_suggestions(&mut self, found: &[&str]) {
        self.suggestions = Suggestions {
            asked: None,
            found: found.iter().map(|id| (*id).to_owned()).collect(),
            fixture: true,
        };
    }
}
