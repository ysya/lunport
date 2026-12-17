//! The page's forms: a host's IAP route, a search scope, and a request for a grant. What they hold, and how what they hold is read.
use crate::i18n::{message, tr};
use super::super::choices::{Choices, choices};
use super::words::ACTIVE_ACCOUNT;
use super::*;

pub(super) fn input(
    value: impl Into<SharedString>,
    w: &mut Window,
    cx: &mut App,
) -> Entity<InputState> {
    cx.new(|cx| InputState::new(w, cx).default_value(value))
}
pub(super) fn placeholder(
    value: impl Into<SharedString>,
    hint: &'static str,
    w: &mut Window,
    cx: &mut App,
) -> Entity<InputState> {
    cx.new(|cx| InputState::new(w, cx).placeholder(hint).default_value(value))
}
pub(super) fn text(input: &Entity<InputState>, cx: &App) -> String {
    input.read(cx).value().trim().to_owned()
}
pub(super) fn optional(input: &Entity<InputState>, cx: &App) -> Option<String> {
    let s = text(input, cx);
    (!s.is_empty()).then_some(s)
}

/// The Google account a route or a scope signs in as: one of gcloud's accounts on this computer, chosen, or typed where gcloud's
/// accounts have not been read. Empty is gcloud's active account.
pub(super) enum AccountPick {
    Choose(Choices<String>),
    Type(Entity<InputState>),
}

impl AccountPick {
    fn typed(account: Option<String>, w: &mut Window, cx: &mut App) -> Self {
        Self::Type(placeholder(account.unwrap_or_default(), tr(ACTIVE_ACCOUNT), w, cx))
    }

    /// A choice among gcloud's accounts, keeping `account` when gcloud does not hold it.
    fn chosen(
        accounts: &GcloudAccountsView,
        account: Option<String>,
        expired: bool,
        w: &mut Window,
        cx: &mut App,
    ) -> Self {
        let mut items = vec![(
            match &accounts.active {
                Some(active) => format!("{} ({active})", tr(ACTIVE_ACCOUNT)),
                None => tr(ACTIVE_ACCOUNT).to_owned(),
            },
            String::new(),
        )];
        for held in &accounts.accounts {
            let label = if expired && held.state == "expired" {
                message("{0} · sign-in expired", &[&held.account])
            } else {
                held.account.clone()
            };
            items.push((label, held.account.clone()));
        }
        let account = account.unwrap_or_default();
        if !account.is_empty() && !items.iter().any(|(_, value)| *value == account) {
            items.push((message("{0} · not signed in on this computer", &[&account]), account.clone()));
        }
        Self::Choose(choices(items, Some(&account), w, cx))
    }

    /// The picker for `account`: a choice where gcloud's accounts were read and gcloud has a folder here, else a field.
    pub(super) fn new(
        accounts: Option<&GcloudAccountsView>,
        account: Option<String>,
        expired: bool,
        w: &mut Window,
        cx: &mut App,
    ) -> Self {
        match accounts.filter(|accounts| accounts.config_found) {
            Some(accounts) => Self::chosen(accounts, account, expired, w, cx),
            None => Self::typed(account, w, cx),
        }
    }

    pub(super) fn value(&self, cx: &App) -> Option<String> {
        match self {
            Self::Choose(choice) => choice
                .read(cx)
                .selected_value()
                .filter(|value| !value.is_empty())
                .cloned(),
            Self::Type(input) => optional(input, cx),
        }
    }
}

/// Draws the page again whenever `input` changes, for what is worked out from it.
fn watch(input: &Entity<InputState>, cx: &mut Context<CloudDocument>) -> gpui::Subscription {
    cx.subscribe(input, |_, _, event: &InputEvent, cx| {
        if matches!(event, InputEvent::Change) {
            cx.notify();
        }
    })
}

pub(super) fn minutes(input: &Entity<InputState>, cx: &App) -> Result<u32, String> {
    text(input, cx)
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=480).contains(n))
        .map(|n| n * 60)
        .ok_or_else(|| tr("Enter a whole number from 1 to 480 minutes.").into())
}

/// The kinds of place a search scope names, with what the dialog calls them and the example it shows.
pub(super) const SCOPE_KINDS: [(&str, &str, &str); 3] = [
    ("projects", "Project", "acme-dev-654321"),
    ("folders", "Folder", "123456789012"),
    ("organizations", "Organization", "987654321098"),
];

pub(super) enum Form {
    Scope {
        kind: Choices<&'static str>,
        id: Entity<InputState>,
        location: Entity<InputState>,
        account: AccountPick,
    },
    Grant {
        row: PamEntitlementView,
        reason: Entity<InputState>,
        duration: Entity<InputState>,
        /// What the request was answered, once it was.
        answer: Option<PamStatusView>,
    },
}
impl Form {
    pub fn scope(accounts: Option<&GcloudAccountsView>, w: &mut Window, cx: &mut App) -> Self {
        Self::Scope {
            kind: choices(
                SCOPE_KINDS.map(|(value, label, _)| (tr(label), value)),
                Some(&"projects"),
                w,
                cx,
            ),
            id: placeholder("", "acme-dev-654321", w, cx),
            location: placeholder("global", "global", w, cx),
            account: AccountPick::new(accounts, None, false, w, cx),
        }
    }
    pub fn grant(row: PamEntitlementView, w: &mut Window, cx: &mut App) -> Self {
        let reason = input(
            row.memory
                .as_ref()
                .map(|m| m.justification.clone())
                .unwrap_or_default(),
            w,
            cx,
        );
        let seconds = row
            .memory
            .as_ref()
            .map_or(row.default_duration_secs, |m| m.duration_secs)
            .min(row.max_duration_secs.unwrap_or(u32::MAX));
        Self::Grant {
            row,
            reason,
            duration: input((seconds / 60).to_string(), w, cx),
            answer: None,
        }
    }
    /// The scope's parent from the kind chosen and the id typed.
    pub(super) fn scope_parent(kind: &Choices<&'static str>, id: &Entity<InputState>, cx: &App) -> String {
        let kind = kind.read(cx).selected_value().copied().unwrap_or("projects");
        format!("{kind}/{}", text(id, cx))
    }
    /// Draws the page again as the form's choices change, for the labels and examples that follow them.
    pub(super) fn watch(&self, w: &mut Window, cx: &mut Context<CloudDocument>) -> Vec<gpui::Subscription> {
        match self {
            Form::Scope { kind, id, .. } => {
                let id = id.clone();
                vec![cx.observe_in(kind, w, move |_, kind, w, cx| {
                    let chosen = kind.read(cx).selected_value().copied();
                    if let Some((_, _, example)) = SCOPE_KINDS.iter().find(|(value, ..)| Some(*value) == chosen) {
                        id.update(cx, |input, cx| input.set_placeholder(*example, w, cx));
                    }
                    cx.notify();
                })]
            }
            Form::Grant { reason, duration, .. } => vec![watch(reason, cx), watch(duration, cx)],
        }
    }
}
