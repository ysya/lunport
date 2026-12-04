//! What the page says of Google accounts, search scopes and grants, in the web interface's words.
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

/// What a route or a scope that names no account signs in as.
pub(super) const ACTIVE_ACCOUNT: &str = "gcloud's active account";

/// Now, in milliseconds after the epoch, as grants give their ends.
pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

/// The state of a sign-in as the page words it: gcloud's three, and the one only a route knows of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum SignIn {
    SignedIn,
    Expired,
    Unknown,
    Missing,
}

impl SignIn {
    pub(super) fn label(self) -> &'static str {
        match self {
            SignIn::SignedIn => "Signed in",
            SignIn::Expired => "Sign-in expired",
            SignIn::Unknown => "Could not be checked",
            SignIn::Missing => "Not signed in on this computer",
        }
    }

    /// Whether the cure is to sign in again.
    pub(super) fn lapsed(self) -> bool {
        matches!(self, SignIn::Expired | SignIn::Missing)
    }
}

/// A row of the Google accounts list.
#[derive(Debug, PartialEq)]
pub(super) struct SignInRow {
    pub(super) account: String,
    pub(super) sign_in: SignIn,
    pub(super) message: Option<String>,
    pub(super) active: bool,
    pub(super) routes: usize,
}

/// The routes' Google accounts: each route's own, `None` for one that uses gcloud's active account.
pub(super) fn route_accounts(library: Option<&CloudLibrary>) -> Vec<Option<String>> {
    library.map_or_else(Vec::new, |library| {
        library
            .hosts
            .iter()
            .filter_map(|host| host.route.as_ref())
            .map(|route| {
                let TransportKind::GcpIap { account, .. } = &route.kind;
                account.clone()
            })
            .collect()
    })
}

/// The rows of Google accounts: each account gcloud holds credentials for, then each account only a route names (this computer
/// has no sign-in for it), in the order of their names. A route counts for the account it names, and a route that names none for
/// gcloud's active account.
pub(super) fn sign_in_rows(gcloud: &GcloudAccountsView, routes: &[Option<String>]) -> Vec<SignInRow> {
    let routes_of = |account: &str| {
        routes
            .iter()
            .filter(|route| route.as_ref().or(gcloud.active.as_ref()).map(String::as_str) == Some(account))
            .count()
    };
    let row = |account: &str, sign_in, message: Option<String>| SignInRow {
        account: account.to_owned(),
        sign_in,
        message,
        active: gcloud.active.as_deref() == Some(account),
        routes: routes_of(account),
    };
    let mut named: Vec<&str> = routes
        .iter()
        .flatten()
        .map(String::as_str)
        .filter(|account| !gcloud.accounts.iter().any(|held| held.account == *account))
        .collect();
    named.sort_unstable();
    named.dedup();
    gcloud
        .accounts
        .iter()
        .map(|held| {
            // A state this release does not know is one that could not be checked.
            let sign_in = match held.state.as_str() {
                "signed_in" => SignIn::SignedIn,
                "expired" => SignIn::Expired,
                _ => SignIn::Unknown,
            };
            row(&held.account, sign_in, held.message.clone())
        })
        .chain(named.into_iter().map(|account| row(account, SignIn::Missing, None)))
        .collect()
}

/// How many routes use an account, in words.
pub(super) fn route_count(count: usize) -> String {
    match count {
        0 => "No routes".into(),
        1 => "1 route".into(),
        _ => format!("{count} routes"),
    }
}

/// What a confirmation asks before an account action: its title, its paragraphs and its button, and whether the action destroys
/// something. Signing in, and adding an account, are asked of no one: the browser is where they are agreed to.
pub(super) fn confirmation(
    action: &AccountAction,
    routes: usize,
    active: bool,
) -> Option<(String, Vec<String>, &'static str, bool)> {
    match action {
        AccountAction::Activate { account } => Some((
            format!("Make {account} gcloud's active account?"),
            vec![format!(
                "gcloud, kubectl, Terraform and every other tool on this computer that uses gcloud's active account will use {account}. Routes that name no account connect as it too."
            )],
            "Make active",
            false,
        )),
        AccountAction::Remove { account } => {
            let using = if routes == 0 {
                String::new()
            } else {
                format!(", and the routes that use it ({routes}) cannot connect until you sign in again")
            };
            let mut body = vec![format!(
                "gcloud revokes this sign-in at Google and deletes its credentials here. Every tool on this computer that uses gcloud loses this account{using}. Google may also end this account's gcloud sign-in on your other computers."
            )];
            if active {
                body.push("gcloud will have no active account until you choose one.".into());
            }
            Some((
                format!("Remove {account} from gcloud on this computer?"),
                body,
                "Remove account",
                true,
            ))
        }
        AccountAction::SignIn { .. } | AccountAction::Add => None,
    }
}

/// The title of the dialog an account action runs in.
pub(super) fn running_title(action: &AccountAction) -> &'static str {
    match action {
        AccountAction::SignIn { .. } => "Sign in to Google",
        AccountAction::Add => "Add a Google account",
        AccountAction::Activate { .. } => "Change gcloud's active account",
        AccountAction::Remove { .. } => "Remove a Google account",
    }
}

/// What the running dialog says while gcloud works.
pub(super) fn running_line(action: &AccountAction) -> String {
    match action {
        AccountAction::SignIn { account } => format!("Finish signing in to {account} in your browser."),
        AccountAction::Add => "Finish signing in to the new account in your browser.".into(),
        AccountAction::Activate { account } => format!("Making {account} gcloud's active account…"),
        AccountAction::Remove { account } => format!("Removing {account} from gcloud…"),
    }
}

/// A scope or an entitlement's parent as the page names it: `project acme-dev-654321`, `folder 123456789012`.
pub(super) fn parent_label(parent: &str) -> String {
    match parent.split_once('/') {
        Some((kind, id)) => {
            let word = match kind {
                "projects" => "project",
                "folders" => "folder",
                "organizations" => "organization",
                other => other,
            };
            format!("{word} {id}")
        }
        None => parent.to_owned(),
    }
}

/// How long a grant may last, in words: `Up to 1 hour`, `Up to 45 minutes`.
pub(super) fn up_to(seconds: u32) -> String {
    let minutes = seconds / 60;
    if minutes >= 60 && minutes % 60 == 0 {
        let hours = minutes / 60;
        format!("Up to {hours} hour{}", if hours == 1 { "" } else { "s" })
    } else {
        format!("Up to {minutes} minute{}", if minutes == 1 { "" } else { "s" })
    }
}

/// An active grant whose known end has passed.
fn expired(state: &str, until: Option<u64>, now: u64) -> bool {
    state == "active" && until.is_some_and(|until| until <= now)
}

/// Whether a grant is held: active before its known end, or activating.
pub(super) fn grant_held(state: &str, until: Option<u64>, now: u64) -> bool {
    state == "activating" || (state == "active" && !expired(state, until, now))
}

/// Whether Request grant is off: the grant is held, or waits for an approver.
pub(super) fn grant_busy(state: &str, until: Option<u64>, now: u64) -> bool {
    grant_held(state, until, now) || state == "approval_awaited"
}

/// What a row says of its grant, or the API's sentence when the grant could not be checked.
pub(super) fn grant_state(state: &str, until: Option<u64>, message: Option<&str>, now: u64) -> String {
    if state == "error" {
        return message.unwrap_or("The grant could not be checked.").to_owned();
    }
    if expired(state, until, now) {
        return "Expired".into();
    }
    match state {
        "active" => until.map_or_else(|| "Active".into(), |until| format!("Active until {}", clock_time(until))),
        "activating" => "Activating…".into(),
        "approval_awaited" => "Awaiting approval".into(),
        _ => "No active grant".into(),
    }
}

/// What the request dialog says of the answer to a request.
pub(super) fn answer_line(view: &PamStatusView, now: u64) -> String {
    let what = view.entitlement.as_deref().unwrap_or("grant");
    if expired(&view.state, view.active_until_ms, now) {
        return format!("{what} · expired");
    }
    match view.state.as_str() {
        "approval_awaited" => "Requested. The grant becomes active once an approver approves it.".into(),
        "active" => match view.active_until_ms {
            Some(until) => format!("{what} · active until {}", clock_time(until)),
            None => format!("{what} · active"),
        },
        "activating" => format!("{what} · activating…"),
        "error" => view.message.clone().unwrap_or_else(|| "The grant could not be checked.".into()),
        _ => "no active grant".into(),
    }
}

/// The most minutes a request on an entitlement may ask for: its own maximum when the search said, within Lunport's 480.
/// The longest justification Google PAM takes from Lunport, in characters.
const MAX_JUSTIFICATION: usize = 512;

/// Whether Request may go, as the web interface decides: a justification on one line of at most 512 characters, and whole minutes
/// from 1 to the entitlement's maximum.
pub(super) fn grant_ready(row: &PamEntitlementView, justification: &str, minutes: &str) -> bool {
    let justification = justification.trim();
    let minutes = minutes.trim();
    !justification.is_empty()
        && justification.chars().count() <= MAX_JUSTIFICATION
        && !justification.chars().any(char::is_control)
        && minutes.bytes().all(|b| b.is_ascii_digit())
        && minutes
            .parse::<u32>()
            .is_ok_and(|whole| (1..=max_minutes(row)).contains(&whole))
}

pub(super) fn max_minutes(row: &PamEntitlementView) -> u32 {
    row.max_duration_secs
        .map_or(480, |seconds| (seconds / 60).clamp(1, 480))
}

/// What makes an entitlement row one: its account and its full name.
pub(super) fn entitlement_key(row: &PamEntitlementView) -> String {
    format!("{}\n{}", row.account.as_deref().unwrap_or_default(), row.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(account: &str, state: &str) -> GcloudAccountView {
        GcloudAccountView {
            account: account.into(),
            state: state.into(),
            message: None,
        }
    }

    #[test]
    fn accounts_list_gcloud_sign_ins_then_the_accounts_only_routes_name() {
        let gcloud = GcloudAccountsView {
            config_found: true,
            active: Some("frank@example.com".into()),
            accounts: vec![held("frank@example.com", "signed_in"), held("ops@example.com", "weird")],
        };
        let routes = [None, Some("frank@example.com".into()), Some("zed@example.com".into())];
        let rows = sign_in_rows(&gcloud, &routes);
        let summary: Vec<_> = rows
            .iter()
            .map(|row| (row.account.as_str(), row.sign_in, row.active, row.routes))
            .collect();
        assert_eq!(
            summary,
            [
                ("frank@example.com", SignIn::SignedIn, true, 2),
                ("ops@example.com", SignIn::Unknown, false, 0),
                ("zed@example.com", SignIn::Missing, false, 1),
            ]
        );
        assert_eq!(route_count(0), "No routes");
        assert_eq!(route_count(2), "2 routes");
    }

    #[test]
    fn scopes_and_grants_are_worded_as_the_web_interface_words_them() {
        assert_eq!(parent_label("projects/acme-dev-654321"), "project acme-dev-654321");
        assert_eq!(parent_label("folders/123456789012"), "folder 123456789012");
        assert_eq!(up_to(3600), "Up to 1 hour");
        assert_eq!(up_to(2700), "Up to 45 minutes");
        assert_eq!(grant_state("none", None, None, 10), "No active grant");
        assert_eq!(grant_state("active", Some(5), None, 10), "Expired");
        assert_eq!(grant_state("error", None, Some("Denied."), 10), "Denied.");
        assert!(grant_busy("approval_awaited", None, 10) && !grant_held("approval_awaited", None, 10));
        assert!(!grant_busy("active", Some(5), 10));
        let remove = AccountAction::Remove {
            account: "ops@example.com".into(),
        };
        let (title, body, button, destructive) = confirmation(&remove, 2, true).unwrap();
        assert_eq!(title, "Remove ops@example.com from gcloud on this computer?");
        assert!(body[0].contains("(2) cannot connect") && body.len() == 2);
        assert!(button == "Remove account" && destructive);
        assert!(confirmation(&AccountAction::Add, 0, false).is_none());
    }
}
