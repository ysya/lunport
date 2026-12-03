//! The page's forms: a host's IAP route, a search scope, and a request for a grant. What they hold, and how what they hold is read.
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
fn placeholder(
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

    pub(super) fn watch(&self, cx: &mut Context<CloudDocument>) -> gpui::Subscription {
        match self {
            Self::Choose(choice) => cx.observe(choice, |_, _, cx| cx.notify()),
            Self::Type(input) => watch(input, cx),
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
    pub project: Entity<InputState>,
    pub(super) zone: Entity<InputState>,
    pub(super) instance: Entity<InputState>,
    pub(super) interface: Entity<InputState>,
    pub account: AccountPick,
    pub(super) os_login: bool,
    /// Whether connecting requires a Privileged Access Manager grant.
    pub(super) pam: bool,
    pub(super) entitlements: Entity<InputState>,
    pub location: Entity<InputState>,
    pub(super) duration: Entity<InputState>,
    /// Whether the Google Cloud options are unfolded.
    pub(super) options: bool,
    /// What the last use of the OS Login username learned.
    pub(super) os_note: Option<String>,
    /// The entitlements the account may request in the project, once looked for.
    pub(super) suggestions: Option<Vec<String>>,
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
        let kind = original
            .as_ref()
            .and_then(|v| v.route.as_ref())
            .map(|r| r.kind.clone())
            .unwrap_or(TransportKind::GcpIap {
                project: String::new(),
                zone: String::new(),
                instance: String::new(),
                interface: "nic0".into(),
                account: None,
                os_login: true,
                pam: None,
            });
        let TransportKind::GcpIap {
            project,
            zone,
            instance,
            interface,
            account,
            os_login,
            pam,
        } = kind;
        let mut form = Self {
            original,
            os_login,
            pam: pam.is_some(),
            alias: placeholder(draft.alias, "production-web", w, cx),
            username: placeholder(draft.user, "deploy", w, cx),
            port: input(draft.port.to_string(), w, cx),
            project: placeholder(project, "my-project-123456", w, cx),
            zone: placeholder(zone, "asia-east1-b", w, cx),
            instance: placeholder(instance, "jumpbox", w, cx),
            interface: placeholder(interface, "nic0", w, cx),
            account: AccountPick::typed(account, w, cx),
            entitlements: placeholder(
                pam.as_ref()
                    .map(|p| p.entitlements.join(", "))
                    .unwrap_or_default(),
                "prod-operate, prod-admin",
                w,
                cx,
            ),
            location: placeholder(
                pam.as_ref()
                    .map(|p| p.location.clone())
                    .unwrap_or_else(|| "global".into()),
                "global",
                w,
                cx,
            ),
            duration: input(
                (pam.map_or(1800, |p| p.duration_secs) / 60).to_string(),
                w,
                cx,
            ),
            options: false,
            os_note: None,
            suggestions: None,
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
        if accounts.is_some_and(|accounts| accounts.config_found) {
            let account = self.account.value(cx);
            self.account = AccountPick::new(accounts, account, true, w, cx);
        }
    }
    /// Draws the page again as the fields change, for the summary and the state of what is saved.
    pub(super) fn watch(&self, cx: &mut Context<CloudDocument>) -> Vec<gpui::Subscription> {
        let mut watched: Vec<_> = [
            &self.alias,
            &self.username,
            &self.port,
            &self.project,
            &self.zone,
            &self.instance,
            &self.interface,
            &self.entitlements,
            &self.location,
            &self.duration,
        ]
        .into_iter()
        .map(|input| watch(input, cx))
        .collect();
        watched.push(self.account.watch(cx));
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
    pub(super) fn entitlement_list(&self, cx: &App) -> Vec<String> {
        text(&self.entitlements, cx)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }
    /// Adds an entitlement the account may request to the list.
    pub(super) fn add_entitlement(&self, id: &str, w: &mut Window, cx: &mut App) {
        let mut list = self.entitlement_list(cx);
        list.push(id.to_owned());
        let joined = list.join(", ");
        self.entitlements
            .update(cx, |input, cx| input.set_value(joined, w, cx));
    }
    pub fn read(&self, cx: &App) -> Result<(HostDraft, TransportKind), String> {
        let old = self
            .original
            .as_ref()
            .and_then(|v| v.route.as_ref())
            .and_then(|r| {
                let TransportKind::GcpIap { pam, .. } = &r.kind;
                pam.as_ref()
            });
        let pam = if self.pam {
            Some(PamCheck {
                entitlements: self.entitlement_list(cx),
                location: text(&self.location, cx),
                duration_secs: minutes(&self.duration, cx)?,
                justification: old.and_then(|p| p.justification.clone()),
            })
        } else {
            None
        };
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
        Ok((
            host,
            TransportKind::GcpIap {
                project: text(&self.project, cx),
                zone: text(&self.zone, cx),
                instance: text(&self.instance, cx),
                interface: text(&self.interface, cx),
                account: self.account.value(cx),
                os_login: self.os_login,
                pam,
            },
        ))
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
            Form::Grant { .. } => Vec::new(),
        }
    }
}
