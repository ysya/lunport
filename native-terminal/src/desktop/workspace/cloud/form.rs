//! The page's forms: a host's IAP route, a search scope, and a request for a grant. What they hold, and how what they hold is read.
use crate::i18n::{message, tr};
use super::super::choices::{Choices, choices};
use super::words::active_account;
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

/// The account of a sign-in: one of those its profile holds on this computer, chosen, or typed where they have not been read. Empty is
/// the profile's active account.
pub(super) enum AccountPick {
    Choose(Choices<String>),
    Type(Entity<InputState>),
}

impl AccountPick {
    /// The choice among the accounts the profile of `who` holds, keeping the one `who` names when it is not one of them.
    fn offered(accounts: &GcloudAccountsView, who: &GoogleIdentity) -> Vec<(String, String)> {
        let default = active_account(who.profile.as_deref());
        let mut items = vec![(
            match &accounts.active {
                Some(active) => format!("{default} ({active})"),
                None => default.to_owned(),
            },
            String::new(),
        )];
        for held in &accounts.accounts {
            let label = if held.state == "expired" {
                message("{0} · sign-in expired", &[&held.account])
            } else {
                held.account.clone()
            };
            items.push((label, held.account.clone()));
        }
        if let Some(account) = who.account.as_ref().filter(|account| !items.iter().any(|(_, value)| value == *account)) {
            let missing = if who.profile.is_some() { "{0} · not signed in to this profile" } else { "{0} · not signed in on this computer" };
            items.push((message(missing, &[account]), account.clone()));
        }
        items
    }

    /// The picker for the account of `who`: a choice where the accounts of its profile were read and gcloud has a folder there, else a
    /// field.
    pub(super) fn new(accounts: Option<&GcloudAccountsView>, who: &GoogleIdentity, w: &mut Window, cx: &mut App) -> Self {
        let account = who.account.clone().unwrap_or_default();
        match accounts.filter(|accounts| accounts.config_found) {
            Some(accounts) => Self::Choose(choices(Self::offered(accounts, who), Some(&account), w, cx)),
            None => Self::Type(placeholder(account, active_account(who.profile.as_deref()), w, cx)),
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
        google: Entity<IdentityPick>,
    },
    /// Which gcloud folder a profile is on this computer.
    Profile {
        /// The profile whose folder is chosen; none for a new one, which is named here.
        of: Option<String>,
        /// Whether this computer has a folder for the profile already, which the chosen one replaces.
        replace: bool,
        name: Entity<InputState>,
        folder: Entity<InputState>,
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
    pub fn scope(w: &mut Window, cx: &mut App) -> Self {
        Self::Scope {
            kind: choices(
                SCOPE_KINDS.map(|(value, label, _)| (tr(label), value)),
                Some(&"projects"),
                w,
                cx,
            ),
            id: placeholder("", "acme-dev-654321", w, cx),
            location: placeholder("global", "global", w, cx),
            google: IdentityPick::new(GoogleIdentity::default(), w, cx),
        }
    }
    /// A new profile, or with `profile` the folder of one this computer has no usable folder for or is to use another of.
    pub fn profile(profile: Option<&CloudProfile>, w: &mut Window, cx: &mut App) -> Self {
        let folder = match profile.map(|profile| &profile.folder) {
            Some(ProfileFolder::Ready(folder) | ProfileFolder::Missing(folder)) => Some(folder.display().to_string()),
            _ => None,
        };
        let of = profile.and_then(|profile| profile.name.clone());
        Self::Profile {
            replace: folder.is_some(),
            name: placeholder(of.clone().unwrap_or_default(), "acme", w, cx),
            folder: placeholder(folder.unwrap_or_default(), "~/acme/gcloud", w, cx),
            of,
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
            Form::Scope { kind, id, google, .. } => {
                let id = id.clone();
                vec![cx.observe_in(kind, w, move |_, kind, w, cx| {
                    let chosen = kind.read(cx).selected_value().copied();
                    if let Some((_, _, example)) = SCOPE_KINDS.iter().find(|(value, ..)| Some(*value) == chosen) {
                        id.update(cx, |input, cx| input.set_placeholder(*example, w, cx));
                    }
                    cx.notify();
                }), cx.observe(google, |_, _, cx| cx.notify())]
            }
            Form::Profile { name, folder, .. } => vec![watch(name, cx), watch(folder, cx)],
            Form::Grant { reason, duration, .. } => vec![watch(reason, cx), watch(duration, cx)],
        }
    }
}
