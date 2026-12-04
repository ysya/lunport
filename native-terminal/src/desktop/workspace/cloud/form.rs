//! The page's forms: a host's IAP route, a search scope, and a request for a grant. What they hold, and how what they hold is read.
use super::super::choices::{Choices, choices};
use super::words::ACTIVE_ACCOUNT;
use super::route_fields::IapFields;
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
        Self::Type(placeholder(account.unwrap_or_default(), ACTIVE_ACCOUNT, w, cx))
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
                Some(active) => format!("{ACTIVE_ACCOUNT} ({active})"),
                None => ACTIVE_ACCOUNT.to_owned(),
            },
            String::new(),
        )];
        for held in &accounts.accounts {
            let label = if expired && held.state == "expired" {
                format!("{} · sign-in expired", held.account)
            } else {
                held.account.clone()
            };
            items.push((label, held.account.clone()));
        }
        let account = account.unwrap_or_default();
        if !account.is_empty() && !items.iter().any(|(_, value)| *value == account) {
            items.push((format!("{account} · not signed in on this computer"), account.clone()));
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

pub(super) struct RouteForm {
    pub original: Option<CloudHost>,
    pub(super) alias: Entity<InputState>,
    pub username: Entity<InputState>,
    pub(super) port: Entity<InputState>,
    /// The route's own fields.
    pub iap: IapFields,
    /// What the last use of the OS Login username learned.
    pub(super) os_note: Option<String>,
    /// What the last check through IAP found.
    pub(super) checked: Option<String>,
    /// What the fields held when the form opened.
    baseline: Option<(HostDraft, TransportKind)>,
}
impl RouteForm {
    pub fn new(original: Option<CloudHost>, w: &mut Window, cx: &mut App) -> Self {
        let draft = original
            .as_ref()
            .map(|v| v.host.draft.clone())
            .unwrap_or(HostDraft {
                alias: String::new(),
                hostname: String::new(),
                user: String::new(),
                port: 22,
            });
        let iap = IapFields::new(
            original.as_ref().and_then(|v| v.route.as_ref()).map(|r| &r.kind),
            w,
            cx,
        );
        let mut form = Self {
            original,
            alias: placeholder(draft.alias, "production-web", w, cx),
            username: placeholder(draft.user, "deploy", w, cx),
            port: input(draft.port.to_string(), w, cx),
            iap,
            os_note: None,
            checked: None,
            baseline: None,
        };
        form.baseline = form.read(cx).ok();
        form
    }
    /// Offers gcloud's accounts in place of the typed account, once they are read.
    pub(super) fn offer_accounts(
        &mut self,
        accounts: Option<&GcloudAccountsView>,
        w: &mut Window,
        cx: &mut App,
    ) {
        self.iap.offer_accounts(accounts, w, cx);
    }
    /// Draws the page again as the fields change, for the summary and the state of what is saved, and looks up the entitlements
    /// the route's account may request as the route's fields name them.
    pub(super) fn watch(&self, cx: &mut Context<CloudDocument>) -> Vec<gpui::Subscription> {
        let mut watched: Vec<_> = [&self.alias, &self.username, &self.port]
            .into_iter()
            .map(|input| watch(input, cx))
            .collect();
        watched.extend(self.iap.watch(CloudDocument::route_changed, cx));
        watched
    }
    /// Whether the fields still hold what the form opened with.
    pub(super) fn unchanged(&self, cx: &App) -> bool {
        self.baseline.is_some() && self.read(cx).ok() == self.baseline
    }
    /// Whether the route fields still hold the saved route, whatever became of the host's own fields. A new host has none.
    pub(super) fn route_unchanged(&self, cx: &App) -> bool {
        let routed = self.original.as_ref().is_some_and(|host| host.route.is_some());
        routed
            && self
                .baseline
                .as_ref()
                .is_some_and(|(_, kind)| self.read(cx).ok().is_some_and(|(_, now)| &now == kind))
    }
    pub fn read(&self, cx: &App) -> Result<(HostDraft, TransportKind), String> {
        let host = HostDraft {
            alias: text(&self.alias, cx),
            hostname: self
                .original
                .as_ref()
                .map(|v| v.host.draft.hostname.clone())
                .unwrap_or_default(),
            user: text(&self.username, cx),
            port: text(&self.port, cx)
                .parse()
                .map_err(|_| "Enter an SSH port from 1 to 65535.")?,
        };
        Ok((host, self.iap.kind(cx)?))
    }
}
pub(super) fn minutes(input: &Entity<InputState>, cx: &App) -> Result<u32, String> {
    text(input, cx)
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=480).contains(n))
        .map(|n| n * 60)
        .ok_or_else(|| "Enter a whole number from 1 to 480 minutes.".into())
}

/// The kinds of place a search scope names, with what the dialog calls them and the example it shows.
pub(super) const SCOPE_KINDS: [(&str, &str, &str); 3] = [
    ("projects", "Project", "acme-dev-654321"),
    ("folders", "Folder", "123456789012"),
    ("organizations", "Organization", "987654321098"),
];

pub(super) enum Form {
    Route(RouteForm),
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
                SCOPE_KINDS.map(|(value, label, _)| (label, value)),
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
            Form::Route(form) => form.watch(cx),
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
