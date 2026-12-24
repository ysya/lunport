//! The words AI access is described in wherever a host, a Group or a database shows it: its card, its details and its row in the
//! AI access settings. One set, so that what a person reads in one place is what they find in the other.
use crate::i18n::{message, tr};
use lunport_service::desktop_core::{
    DesktopCore,
    ai::{AccessRow, AccessRows, ApprovalMode, McpStatus},
};

/// Whether AI clients are served on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Service {
    /// AI access could not be read.
    Unknown,
    /// AI access is switched off. What was allowed is kept for when it is on again.
    Off,
    /// AI access is on, but the local service that clients connect to is not running.
    Down,
    On,
}

impl Service {
    pub(crate) fn of(status: &McpStatus) -> Self {
        if !status.enabled {
            Self::Off
        } else if status.bridge_active || previewing() {
            Self::On
        } else {
            Self::Down
        }
    }
}

/// An interface preview serves no client; it shows the pages of a Lunport that does.
fn previewing() -> bool {
    #[cfg(debug_assertions)]
    {
        static PREVIEW: std::sync::LazyLock<bool> =
            std::sync::LazyLock::new(|| std::env::args_os().nth(1).is_some_and(|flag| flag == "--preview"));
        *PREVIEW
    }
    #[cfg(not(debug_assertions))]
    false
}

/// AI access as a page other than its settings reads it: whether clients are served, how their requests are reviewed, and what
/// each host, Group and database is allowed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reading {
    pub(crate) service: Service,
    pub(crate) mode: ApprovalMode,
    pub(crate) rows: AccessRows,
}

impl Reading {
    /// Reads the owner. This waits for the owner's locks, so it is taken off the window's thread.
    pub(crate) fn take(core: &DesktopCore) -> Result<Self, String> {
        let status = core.ai_status()?;
        Ok(Self {
            service: Service::of(&status),
            mode: status.approval_mode,
            rows: core.ai_access_rows()?,
        })
    }
}

/// What a host, a Group or a database says first of its AI access: the first thing that keeps AI clients from it, or that they
/// are allowed. `allowed` is whether access to it is saved, its own or a Group's.
pub(crate) fn state(service: Service, allowed: bool) -> &'static str {
    match (service, allowed) {
        (Service::Unknown, _) => tr("Status unavailable"),
        (Service::Off, true) => tr("Paused · access saved"),
        (Service::Off, false) => tr("Off · no access saved"),
        (_, false) => tr("Not allowed"),
        (Service::Down, true) => tr("Service unavailable"),
        (Service::On, true) => tr("Allowed"),
    }
}

/// Where a host's or a Group's access comes from: itself, a Group above it (`via`, by name), or both. `None` when nothing
/// allows it.
pub(crate) fn source(direct: bool, via: Option<&str>) -> Option<String> {
    match (direct, via) {
        (true, Some(group)) => Some(message("Direct access + via {0}", &[&group])),
        (true, None) => Some(tr("Direct access").to_owned()),
        (false, Some(group)) => Some(message("Via {0}", &[&group])),
        (false, None) => None,
    }
}

/// The button that takes away a host's or a Group's own access. While AI access is off it removes what was saved.
pub(crate) fn remove_label(service: Service) -> &'static str {
    if service == Service::Off { tr("Remove saved access") } else { tr("Remove direct access") }
}

/// The button that gives a host or a Group access of its own, named `allow` while AI access is on. While it is off the access
/// is only saved.
pub(crate) fn allow_label(service: Service, allow: &'static str) -> &'static str {
    if service == Service::Off { tr("Save access") } else { tr(allow) }
}

/// How a host stands for AI clients: by access of its own, through a Group it is in, or both.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HostAccess {
    /// Access saved for the host itself.
    pub(crate) direct: bool,
    /// The owner says a Group allows the host. It says so only of a host without access of its own.
    inherited: bool,
    /// The nearest allowed Group the host is in, by its id and by its name as it is shown.
    pub(crate) group: Option<(String, String)>,
}

impl HostAccess {
    /// The access of the host `id` in `rows`. `groups` are the Groups the host is in, nearest first, each by id and name. `None`
    /// when the rows do not list the host.
    pub(crate) fn of(rows: &AccessRows, id: &str, groups: &[(&str, &str)]) -> Option<Self> {
        let row = rows.hosts.iter().find(|row| row.id == id)?;
        let group = groups
            .iter()
            .find(|(id, _)| rows.groups.iter().any(|group| group.id == *id && group.allowed))
            .map(|(id, name)| ((*id).to_owned(), crate::ai_request::reveal(name)));
        Some(Self { direct: row.allowed, inherited: row.inherited, group })
    }

    /// Whether access to the host is saved, its own or a Group's.
    pub(crate) fn allowed(&self) -> bool {
        self.direct || self.inherited || self.group.is_some()
    }

    /// The name of the Group that allows the host, or "a Group" for one the library does not name.
    pub(crate) fn via(&self) -> Option<&str> {
        match &self.group {
            Some((_, name)) => Some(name),
            None if self.inherited => Some(tr("a Group")),
            None => None,
        }
    }
}

/// What a host's details offer to do about its AI access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostStep {
    /// Give the host access of its own.
    Allow,
    /// Take the host's own access away. A Group's access, if there is one, stays.
    RemoveDirect,
    /// Only a Group allows the host, so the Group's row in the settings is where that changes.
    ViewGroup,
    Nothing,
}

pub(crate) fn host_step(service: Service, access: &HostAccess) -> HostStep {
    match service {
        Service::Unknown => HostStep::Nothing,
        _ if access.direct => HostStep::RemoveDirect,
        _ if access.allowed() => HostStep::ViewGroup,
        _ => HostStep::Allow,
    }
}

/// How much a line of a host's AI access asks to be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Weight {
    Plain,
    Warning,
}

/// What a host's details say under the state of its AI access, the most pressing first: what is off, then what an allowed
/// host's requests go through, or what allowing it would start.
pub(crate) fn host_notes(service: Service, mode: ApprovalMode, access: &HostAccess) -> Vec<(String, Weight)> {
    let plain = |text: &str| (text.to_owned(), Weight::Plain);
    let warning = |text: &str| (text.to_owned(), Weight::Warning);
    let mut notes = Vec::new();
    match service {
        Service::Unknown => return vec![plain(tr("Lunport could not read AI access for this host."))],
        Service::Off => {
            return vec![plain(if access.allowed() {
                tr("AI access is off on this device. This host's access is kept for when it is on again.")
            } else {
                tr("AI access is off on this device, so no AI client can use this host.")
            })];
        }
        Service::Down => {
            notes.push(warning(tr("The local AI service is unavailable. Restart Lunport to connect tools.")));
        }
        Service::On => {}
    }
    let auto = mode == ApprovalMode::AutoLog;
    if !access.allowed() {
        notes.push(plain(tr("AI clients cannot see or use this host.")));
        if auto {
            notes.push(warning(tr("Auto-log is on: once you allow this host, AI clients' commands and file transfers on it run without asking you, until you remove the access.")));
        }
        return notes;
    }
    notes.push(if auto {
        warning(tr("Auto-log is on: AI clients' commands and file transfers on this host run without asking you."))
    } else {
        plain(tr("Lunport asks you before each command and file transfer of an AI client."))
    });
    if let Some(group) = access.via() {
        notes.push((
            if access.direct {
                message("Removing the direct access keeps the access through {0}.", &[&group])
            } else {
                message("The access comes from {0} and covers every host in that Group.", &[&group])
            },
            Weight::Plain,
        ));
    }
    notes
}

/// What a host's card says of its AI access when the pointer rests on its mark. `None` for a host no access is saved for,
/// which has no mark.
pub(crate) fn host_mark(service: Service, access: &HostAccess) -> Option<String> {
    let source = source(access.direct, access.via())?;
    Some(message("AI access: {0} · {1}", &[&state(service, true), &source]))
}

/// How the host a database goes through stands for an AI client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteAccess {
    /// It goes through no host, or through one the client is allowed.
    Open,
    /// The host it goes through is no longer in the library.
    Missing,
    /// The client is not allowed the host it goes through.
    Refused,
}

/// How the host `host` stands, by the hosts' access: a database that names none goes through none.
pub(super) fn route_access(host: Option<&str>, hosts: &[AccessRow]) -> RouteAccess {
    let Some(host) = host else {
        return RouteAccess::Open;
    };
    match hosts.iter().find(|row| row.id == host) {
        None => RouteAccess::Missing,
        Some(row) if row.allowed || row.inherited => RouteAccess::Open,
        Some(_) => RouteAccess::Refused,
    }
}

/// What keeps an AI client from a database whatever its own access says.
pub(crate) fn access_block(service: Service, route: RouteAccess) -> Option<&'static str> {
    match (service, route) {
        (Service::Unknown, _) => Some(tr("Status unavailable")),
        (Service::Off, _) => Some(tr("Paused")),
        (Service::Down, _) => Some(tr("Service unavailable")),
        (Service::On, RouteAccess::Missing) => Some(tr("Route unavailable")),
        (Service::On, RouteAccess::Refused) => Some(tr("Blocked by route")),
        (Service::On, RouteAccess::Open) => None,
    }
}

/// What a database's Direct SQL access line says: `allowed` is whether its own access is on.
pub(crate) fn sql_status(service: Service, allowed: bool, route: RouteAccess) -> &'static str {
    match service {
        Service::Unknown | Service::Off => state(service, allowed),
        _ if !allowed => state(service, false),
        _ => access_block(service, route).unwrap_or(tr("Allowed")),
    }
}

/// What the badge of a host's or a Group's row says. `partial` is a Group that only some of its hosts or subgroups are allowed
/// in.
pub(super) fn row_label(service: Service, allowed: bool, partial: bool) -> &'static str {
    match service {
        Service::Down | Service::On if !allowed && partial => tr("Partial"),
        _ => state(service, allowed || partial),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lunport_service::desktop_core::ai::{GroupAccessRow, HostScope};

    fn row(id: &str, allowed: bool, inherited: bool) -> AccessRow {
        AccessRow { id: id.into(), name: id.into(), allowed, inherited }
    }

    fn rows() -> AccessRows {
        let group = |id: &str, allowed| GroupAccessRow { id: id.into(), scope: HostScope::Local, name: id.into(), allowed };
        AccessRows {
            generation: "7".into(),
            hosts: vec![
                row("host-none", false, false),
                row("host-own", true, false),
                row("host-group", false, true),
                row("host-both", true, false),
                row("host-unnamed", false, true),
            ],
            groups: vec![group("group-production", true), group("group-databases", false), group("group-staging", false)],
            databases: vec![],
        }
    }

    fn access(id: &str, groups: &[(&str, &str)]) -> HostAccess {
        HostAccess::of(&rows(), id, groups).unwrap()
    }

    const PRODUCTION: [(&str, &str); 2] = [("group-databases", "Databases"), ("group-production", "Production")];

    #[test]
    fn the_state_names_the_first_thing_that_keeps_ai_clients_out() {
        assert_eq!(state(Service::Unknown, true), "Status unavailable");
        assert_eq!(state(Service::Unknown, false), "Status unavailable");
        assert_eq!(state(Service::Off, true), "Paused · access saved");
        assert_eq!(state(Service::Off, false), "Off · no access saved");
        assert_eq!(state(Service::Down, false), "Not allowed");
        assert_eq!(state(Service::Down, true), "Service unavailable");
        assert_eq!(state(Service::On, false), "Not allowed");
        assert_eq!(state(Service::On, true), "Allowed");
    }

    #[test]
    fn a_host_is_allowed_by_itself_through_the_nearest_allowed_group_or_both() {
        let none = access("host-none", &[("group-staging", "Staging")]);
        assert!(!none.allowed());
        assert_eq!(source(none.direct, none.via()), None);

        let own = access("host-own", &[]);
        assert!(own.allowed());
        assert_eq!(source(own.direct, own.via()).as_deref(), Some("Direct access"));

        // The Group the host is in has no access of its own; the Group above it has.
        let group = access("host-group", &PRODUCTION);
        assert!(group.allowed());
        assert_eq!(group.group, Some(("group-production".into(), "Production".into())));
        assert_eq!(source(group.direct, group.via()).as_deref(), Some("Via Production"));

        let both = access("host-both", &PRODUCTION);
        assert_eq!(source(both.direct, both.via()).as_deref(), Some("Direct access + via Production"));

        // The owner says a Group allows it, and the library read here does not name that Group.
        let unnamed = access("host-unnamed", &[]);
        assert!(unnamed.allowed());
        assert_eq!(source(unnamed.direct, unnamed.via()).as_deref(), Some("Via a Group"));

        assert_eq!(HostAccess::of(&rows(), "host-gone", &[]), None);
    }

    #[test]
    fn details_offer_the_one_step_that_changes_a_hosts_own_access() {
        let (none, own) = (access("host-none", &[]), access("host-own", &[]));
        let (group, both) = (access("host-group", &PRODUCTION), access("host-both", &PRODUCTION));
        for service in [Service::Off, Service::Down, Service::On] {
            assert_eq!(host_step(service, &none), HostStep::Allow);
            assert_eq!(host_step(service, &own), HostStep::RemoveDirect);
            assert_eq!(host_step(service, &group), HostStep::ViewGroup);
            assert_eq!(host_step(service, &both), HostStep::RemoveDirect);
        }
        // Nothing is offered while what the host is allowed cannot be read.
        assert_eq!(host_step(Service::Unknown, &none), HostStep::Nothing);
        assert_eq!(host_step(Service::Unknown, &own), HostStep::Nothing);
    }

    #[test]
    fn the_buttons_save_or_remove_saved_access_while_ai_access_is_off() {
        assert_eq!(allow_label(Service::On, "Allow host"), "Allow host");
        assert_eq!(allow_label(Service::Down, "Allow Group"), "Allow Group");
        assert_eq!(allow_label(Service::Off, "Allow host"), "Save access");
        assert_eq!(remove_label(Service::On), "Remove direct access");
        assert_eq!(remove_label(Service::Off), "Remove saved access");
    }

    #[test]
    fn auto_log_is_a_warning_before_a_host_is_allowed_and_while_it_is() {
        let (none, own) = (access("host-none", &[]), access("host-own", &[]));
        let weights = |notes: Vec<(String, Weight)>| notes.into_iter().map(|(_, weight)| weight).collect::<Vec<_>>();

        let asked = host_notes(Service::On, ApprovalMode::Ask, &own);
        assert_eq!(asked[0].0, "Lunport asks you before each command and file transfer of an AI client.");
        assert_eq!(weights(asked), [Weight::Plain]);

        let unreviewed = host_notes(Service::On, ApprovalMode::AutoLog, &own);
        assert!(unreviewed[0].0.starts_with("Auto-log is on: AI clients' commands"));
        assert_eq!(weights(unreviewed), [Weight::Warning]);

        assert_eq!(weights(host_notes(Service::On, ApprovalMode::Ask, &none)), [Weight::Plain]);
        let before = host_notes(Service::On, ApprovalMode::AutoLog, &none);
        assert!(before[1].0.starts_with("Auto-log is on: once you allow this host"));
        assert_eq!(weights(before), [Weight::Plain, Weight::Warning]);
    }

    #[test]
    fn a_hosts_notes_say_what_is_off_and_where_a_groups_access_comes_from() {
        let (none, own) = (access("host-none", &[]), access("host-own", &[]));
        let (group, both) = (access("host-group", &PRODUCTION), access("host-both", &PRODUCTION));
        let texts = |notes: Vec<(String, Weight)>| notes.into_iter().map(|(text, _)| text).collect::<Vec<_>>();

        assert_eq!(texts(host_notes(Service::Unknown, ApprovalMode::Ask, &own)), ["Lunport could not read AI access for this host."]);
        // While AI access is off the review mode is not what matters, Auto-log or not.
        assert_eq!(
            texts(host_notes(Service::Off, ApprovalMode::AutoLog, &own)),
            ["AI access is off on this device. This host's access is kept for when it is on again."]
        );
        assert_eq!(
            texts(host_notes(Service::Off, ApprovalMode::Ask, &none)),
            ["AI access is off on this device, so no AI client can use this host."]
        );
        let down = host_notes(Service::Down, ApprovalMode::Ask, &own);
        assert_eq!(down[0], ("The local AI service is unavailable. Restart Lunport to connect tools.".to_owned(), Weight::Warning));
        assert_eq!(down.len(), 2);

        assert_eq!(
            texts(host_notes(Service::On, ApprovalMode::Ask, &group))[1],
            "The access comes from Production and covers every host in that Group."
        );
        assert_eq!(
            texts(host_notes(Service::On, ApprovalMode::Ask, &both))[1],
            "Removing the direct access keeps the access through Production."
        );
    }

    #[test]
    fn a_card_is_marked_only_when_access_to_its_host_is_saved() {
        assert_eq!(host_mark(Service::On, &access("host-none", &[])), None);
        assert_eq!(host_mark(Service::On, &access("host-own", &[])).as_deref(), Some("AI access: Allowed · Direct access"));
        assert_eq!(
            host_mark(Service::Off, &access("host-group", &PRODUCTION)).as_deref(),
            Some("AI access: Paused · access saved · Via Production")
        );
        assert_eq!(
            host_mark(Service::Down, &access("host-both", &PRODUCTION)).as_deref(),
            Some("AI access: Service unavailable · Direct access + via Production")
        );
    }

    #[test]
    fn a_database_is_blocked_by_a_route_host_the_client_is_not_allowed() {
        use RouteAccess::{Missing, Open, Refused};
        assert_eq!(sql_status(Service::Unknown, true, Open), "Status unavailable");
        assert_eq!(sql_status(Service::On, false, Refused), "Not allowed");
        assert_eq!(sql_status(Service::Off, true, Refused), "Paused · access saved");
        assert_eq!(sql_status(Service::Off, false, Open), "Off · no access saved");
        assert_eq!(sql_status(Service::Down, true, Open), "Service unavailable");
        assert_eq!(sql_status(Service::On, true, Missing), "Route unavailable");
        assert_eq!(sql_status(Service::On, true, Refused), "Blocked by route");
        assert_eq!(sql_status(Service::On, true, Open), "Allowed");
        assert_eq!(access_block(Service::On, Open), None);
        assert_eq!(access_block(Service::Off, Open), Some("Paused"));
        assert_eq!(access_block(Service::Down, Refused), Some("Service unavailable"));
    }

    #[test]
    fn a_route_host_is_open_when_allowed_itself_or_through_a_group() {
        let hosts = [row("host-own", true, false), row("host-group", false, true), row("host-none", false, false)];
        assert_eq!(route_access(None, &hosts), RouteAccess::Open);
        assert_eq!(route_access(Some("host-own"), &hosts), RouteAccess::Open);
        assert_eq!(route_access(Some("host-group"), &hosts), RouteAccess::Open);
        assert_eq!(route_access(Some("host-none"), &hosts), RouteAccess::Refused);
        assert_eq!(route_access(Some("host-gone"), &hosts), RouteAccess::Missing);
    }

    #[test]
    fn a_rows_badge_tells_saved_access_from_access_that_applies_now() {
        assert_eq!(row_label(Service::Unknown, true, false), "Status unavailable");
        assert_eq!(row_label(Service::On, true, false), "Allowed");
        assert_eq!(row_label(Service::On, false, true), "Partial");
        assert_eq!(row_label(Service::On, false, false), "Not allowed");
        assert_eq!(row_label(Service::Off, true, false), "Paused · access saved");
        assert_eq!(row_label(Service::Off, false, true), "Paused · access saved");
        assert_eq!(row_label(Service::Off, false, false), "Off · no access saved");
        assert_eq!(row_label(Service::Down, true, false), "Service unavailable");
    }
}
