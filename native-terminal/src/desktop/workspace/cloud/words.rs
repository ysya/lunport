//! What the page says of Google accounts, search scopes and grants, in the web interface's words.
use crate::i18n::{message, tr};
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

/// What a record of `profile` that names no account signs in as: gcloud's active account on this computer, or the one of the named profile.
pub(super) fn active_account(profile: Option<&str>) -> &'static str {
    match profile {
        None => tr("System default account"),
        Some(_) => tr("Profile default account"),
    }
}

/// The account of a sign-in in words, where its profile is said apart.
pub(crate) fn account(who: &GoogleIdentity) -> String {
    who.account.clone().unwrap_or_else(|| active_account(who.profile.as_deref()).to_owned())
}

/// A sign-in in words: its account, and its profile unless that is the default one. The same email can be in two profiles, so an account of a
/// named profile is never shown without it.
pub(crate) fn identity(who: &GoogleIdentity) -> String {
    let account = account(who);
    match &who.profile {
        None => account,
        Some(profile) => message("{0} · profile {1}", &[&account, profile]),
    }
}

/// What keeps a profile from being used on this computer, with what to do about it.
pub(super) fn folder_problem(profile: &CloudProfile) -> Option<String> {
    let name = profile.name.as_ref()?;
    match profile.folder {
        ProfileFolder::Ready(_) => None,
        ProfileFolder::Missing(_) => Some(message(
            "The gcloud folder of the Google Cloud profile “{0}” is not available. Choose its folder again on the Google Cloud page.",
            &[name],
        )),
        ProfileFolder::NotSetUp => Some(message(
            "The Google Cloud profile “{0}” is not set up on this computer. Add it on the Google Cloud page and choose its gcloud folder.",
            &[name],
        )),
    }
}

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
    /// The words for it in the default profile, or in a `named` one, whose account may well be signed in under another.
    pub(super) fn label(self, named: bool) -> &'static str {
        match self {
            SignIn::SignedIn => tr("Signed in"),
            SignIn::Expired => tr("Sign-in expired"),
            SignIn::Unknown => tr("Could not be checked"),
            SignIn::Missing if named => tr("Not signed in to this profile"),
            SignIn::Missing => tr("Not signed in on this computer"),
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

/// The Google accounts of the routes that use `profile`: each route's own, `None` for one that uses the profile's active account.
pub(super) fn route_accounts(library: Option<&CloudLibrary>, profile: Option<&str>) -> Vec<Option<String>> {
    library.map_or_else(Vec::new, |library| {
        library
            .hosts
            .iter()
            .filter_map(|host| host.route.as_ref()?.kind.google())
            .filter(|who| who.profile.as_deref() == profile)
            .map(|who| who.account)
            .collect()
    })
}

/// The rows of a profile's Google accounts: each account gcloud holds credentials for there, then each account only a route names (the
/// profile has no sign-in for it), in the order of their names. A route counts for the account it names, and a route that names none for
/// the profile's active account.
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
        0 => tr("No routes").into(),
        1 => tr("1 route").into(),
        _ => message("{0} routes", &[&count]),
    }
}

/// What is known of the account an action is for, in the profile it acts on.
#[derive(Clone, Copy, Default)]
pub(super) struct Standing {
    /// How many routes use it there.
    pub(super) routes: usize,
    /// Whether it is the profile's active account.
    pub(super) active: bool,
    /// Whether another profile of this computer holds the same account.
    pub(super) elsewhere: bool,
}

/// What a confirmation asks before an account action in `profile`: its title, its paragraphs and its button, and whether the action
/// destroys something. Signing in, and adding an account, are asked of no one: the browser is where they are agreed to.
pub(super) fn confirmation(
    action: &AccountAction,
    profile: Option<&str>,
    Standing { routes, active, elsewhere }: Standing,
) -> Option<(String, Vec<String>, &'static str, bool)> {
    match (action, profile) {
        (AccountAction::Activate { account }, Some(profile)) => Some((
            message("Set {0} as the default account of profile {1}?", &[account, &profile]),
            vec![message(
                "Tools and connections that use this profile's default account on this computer will use {0}. Other profiles are not changed.",
                &[account],
            )],
            tr("Set as default"),
            false,
        )),
        (AccountAction::Activate { account }, None) => Some((
            message("Set {0} as the default gcloud account?", &[&account]),
            vec![message(
                "Tools that use the gcloud default on this computer will use {0}. Connections with a specific account keep using it.",
                &[&account],
            )],
            tr("Set as default"),
            false,
        )),
        (AccountAction::Remove { account }, profile) => {
            let using = if routes == 0 {
                String::new()
            } else {
                message(", and the routes that use it ({0}) cannot connect until you sign in again", &[&routes])
            };
            let what = match profile {
                None => "gcloud revokes this sign-in at Google and deletes its credentials here. Every tool on this computer that uses gcloud loses this account{0}. Google may also end this account's gcloud sign-in on your other computers.",
                Some(_) => "gcloud revokes this sign-in at Google and deletes its credentials in this profile's folder. Every tool that uses the folder loses this account{0}. Google may also end this account's gcloud sign-in on your other computers.",
            };
            let mut body = vec![message(what, &[&using])];
            if elsewhere {
                body.push(tr("Another profile on this computer is signed in to the same account. Google may end that gcloud sign-in too.").into());
            }
            if active {
                body.push(match profile {
                    None => tr("gcloud will have no default account until you choose one.").into(),
                    Some(_) => tr("The profile will have no default gcloud account until you choose one.").into(),
                });
            }
            Some((
                match profile {
                    None => message("Remove {0} from gcloud on this computer?", &[&account]),
                    Some(profile) => message("Remove {0} from profile {1}?", &[account, &profile]),
                },
                body,
                tr("Remove account"),
                true,
            ))
        }
        (AccountAction::SignIn { .. } | AccountAction::Add, _) => None,
    }
}

/// The title of the dialog an account action runs in.
pub(super) fn running_title(action: &AccountAction) -> &'static str {
    match action {
        AccountAction::SignIn { .. } => tr("Sign in to Google"),
        AccountAction::Add => tr("Add a Google account"),
        AccountAction::Activate { .. } => tr("Change the default gcloud account"),
        AccountAction::Remove { .. } => tr("Remove a Google account"),
    }
}

/// What the running dialog says an account action reaches.
pub(super) fn running_reach(profile: Option<&str>) -> String {
    match profile {
        None => tr("Lunport runs gcloud on this computer; the change applies to every tool that uses gcloud.").into(),
        Some(profile) => message(
            "Lunport runs gcloud on this computer in the folder of profile {0}. Other profiles are not changed.",
            &[&profile],
        ),
    }
}

/// What the running dialog says while gcloud works.
pub(super) fn running_line(action: &AccountAction, profile: Option<&str>) -> String {
    match action {
        AccountAction::Activate { account } if let Some(profile) = profile => {
            message("Setting {0} as the default account of profile {1}…", &[account, &profile])
        }
        AccountAction::SignIn { account } => message("Finish signing in to {0} in your browser.", &[&account]),
        AccountAction::Add => tr("Finish signing in to the new account in your browser.").into(),
        AccountAction::Activate { account } => message("Setting {0} as the default gcloud account…", &[&account]),
        AccountAction::Remove { account } => message("Removing {0} from gcloud…", &[&account]),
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
        message(if hours == 1 { "Up to {0} hour" } else { "Up to {0} hours" }, &[&hours])
    } else {
        message(if minutes == 1 { "Up to {0} minute" } else { "Up to {0} minutes" }, &[&minutes])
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
pub(super) fn grant_state(state: &str, until: Option<u64>, error: Option<&str>, now: u64) -> String {
    if state == "error" {
        return error.unwrap_or(tr("The grant could not be checked.")).to_owned();
    }
    if expired(state, until, now) {
        return tr("Expired").into();
    }
    match state {
        "active" => until.map_or_else(|| tr("Active").into(), |until| message("Active until {0}", &[&clock_time(until)])),
        "activating" => tr("Activating…").into(),
        "approval_awaited" => tr("Awaiting approval").into(),
        _ => tr("No active grant").into(),
    }
}

/// What the request dialog says of the answer to a request.
pub(super) fn answer_line(view: &PamStatusView, now: u64) -> String {
    let what = view.entitlement.as_deref().unwrap_or("grant");
    if expired(&view.state, view.active_until_ms, now) {
        return message("{0} · expired", &[&what]);
    }
    match view.state.as_str() {
        "approval_awaited" => tr("Requested. The grant becomes active once an approver approves it.").into(),
        "active" => match view.active_until_ms {
            Some(until) => message("{0} · active until {1}", &[&what, &clock_time(until)]),
            None => message("{0} · active", &[&what]),
        },
        "activating" => message("{0} · activating…", &[&what]),
        "error" => view.message.clone().unwrap_or_else(|| tr("The grant could not be checked.").into()),
        _ => tr("no active grant").into(),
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

/// What a question asks before this computer forgets the folder of `profile`: its title and its paragraphs.
pub(super) fn forgetting(profile: &str, uses: usize) -> (String, Vec<String>) {
    let mut body = vec![tr("Lunport forgets which gcloud folder this profile is on this computer. The folder and its sign-ins stay as they are.").to_owned()];
    if uses > 0 {
        body.push(message(
            "Saved hosts, databases and search scopes that use it ({0}) stay, and cannot connect from this computer until you choose its folder again.",
            &[&uses],
        ));
    }
    (message("Remove profile {0} from this computer?", &[&profile]), body)
}

/// Who a row of the Access tab looks as.
pub(super) fn scope_identity(scope: &PamScopeView) -> GoogleIdentity {
    GoogleIdentity { profile: scope.profile.clone(), account: scope.account.clone() }
}

pub(super) fn entitlement_identity(row: &PamEntitlementView) -> GoogleIdentity {
    GoogleIdentity { profile: row.profile.clone(), account: row.account.clone() }
}

/// What makes an entitlement row one: its sign-in and its full name.
pub(super) fn entitlement_key(row: &PamEntitlementView) -> (GoogleIdentity, String) {
    (entitlement_identity(row), row.name.clone())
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
        let standing = Standing { routes: 2, active: true, elsewhere: false };
        let (title, body, button, destructive) = confirmation(&remove, None, standing).unwrap();
        assert_eq!(title, "Remove ops@example.com from gcloud on this computer?");
        assert!(body[0].contains("(2) cannot connect") && body.len() == 2);
        assert!(button == "Remove account" && destructive);
        assert!(confirmation(&AccountAction::Add, None, Standing::default()).is_none());
    }

    #[test]
    fn what_is_done_in_a_named_profile_names_it() {
        let account = "ops@example.com".to_owned();
        let standing = Standing { routes: 0, active: true, elsewhere: true };
        let (title, body, ..) = confirmation(&AccountAction::Remove { account: account.clone() }, Some("acme"), standing).unwrap();
        assert_eq!(title, "Remove ops@example.com from profile acme?");
        assert!(body[0].contains("this profile's folder") && body[1].starts_with("Another profile") && body.len() == 3);
        let activate = AccountAction::Activate { account: account.clone() };
        let (title, body, ..) = confirmation(&activate, Some("acme"), Standing::default()).unwrap();
        assert!(title.ends_with("of profile acme?") && body[0].ends_with("Other profiles are not changed."));
        assert!(running_line(&activate, Some("acme")).ends_with("of profile acme…"));
        assert!(!running_line(&activate, None).contains("profile"));
        assert_eq!(forgetting("acme", 0).1.len(), 1);
        assert!(forgetting("acme", 3).1[1].contains("(3) stay"));
    }

    #[test]
    fn a_sign_in_of_a_named_profile_is_never_worded_as_that_of_another() {
        let who = |profile, account| GoogleIdentity::new(profile, account);
        assert_eq!(identity(&who(None, Some("ops@example.com"))), "ops@example.com");
        assert_eq!(identity(&who(Some("acme"), Some("ops@example.com"))), "ops@example.com · profile acme");
        assert_eq!(identity(&who(None, None)), "System default account");
        assert_eq!(identity(&who(Some("acme"), None)), "Profile default account · profile acme");
    }
}
