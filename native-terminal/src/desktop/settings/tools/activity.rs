//! The AI activity page: every AI request the profile recorded, newest first, narrowed by its client, host, action and what became
//! of it, read again while the page is open.
use super::Settings;
use crate::ui;
use gpui::{
    AnyElement, App, ClipboardItem, Context, Div, ElementId, Entity, FontWeight, Hsla, IntoElement,
    SharedString, Subscription, Window, div, prelude::*, relative, rems,
};
use gpui_component::{
    ActiveTheme, Disableable, IndexPath,
    button::ButtonVariants,
    input::{InputEvent, InputState},
    select::{Select, SelectEvent, SelectItem, SelectState},
};
use lunport_service::desktop_core::activity::{RecordedTime, recorded_time};
use lunport_service::mcp::{ApprovalMode, McpAuditEntry, McpReview, McpStopKind, McpWindow};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How many entries the page shows at first, and how many more each time it is asked.
const PAGE: usize = 100;
/// How often an open page asks whether the log moved on.
const REFRESH: Duration = Duration::from_secs(2);
/// The width of an entry's detail labels, the widest of which is "Recorded outcome".
const DETAIL_LABEL: f32 = 6.8;
/// Why an entry's host cannot be shown.
const HOST_GONE: &str = "This host is no longer in your library.";

/// What became of a request; Unknown is counted under All only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Succeeded,
    Failed,
    NotRun,
    Error,
    Unknown,
}

/// The kind of action a request asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Command,
    Transfer,
    Tunnel,
    Database,
    Tmux,
    Change,
    ServerKey,
}

const CHIPS: [(Option<Kind>, &str); 5] = [
    (None, "All"),
    (Some(Kind::Succeeded), "Succeeded"),
    (Some(Kind::Failed), "Failed"),
    (Some(Kind::NotRun), "Not run"),
    (Some(Kind::Error), "Error"),
];
const ACTIONS: [(Action, &str); 7] = [
    (Action::Command, "Commands"),
    (Action::Transfer, "File transfers"),
    (Action::Tunnel, "Tunnels"),
    (Action::Database, "Databases"),
    (Action::Tmux, "tmux"),
    (Action::Change, "Host and route changes"),
    (Action::ServerKey, "Server keys"),
];

/// The outcomes that record a completed change, and what the page calls each.
fn done(outcome: &str) -> Option<&'static str> {
    Some(match outcome {
        "scp_uploaded" => "Uploaded",
        "scp_downloaded" => "Downloaded",
        "host_created" => "Host created",
        "host_updated" => "Host updated",
        "host_key_verified" => "Fingerprint verified",
        "transport_set" => "Route saved",
        "transport_removed" => "Route removed",
        "tunnel_created" => "Tunnel created",
        "tunnel_updated" => "Tunnel updated",
        "tunnel_deleted" => "Tunnel deleted",
        "tunnel_started" => "Tunnel started",
        "tunnel_stopped" => "Tunnel stopped",
        "database_created" => "Database created",
        "database_updated" => "Database updated",
        "database_deleted" => "Database deleted",
        "database_started" => "Database started",
        "database_stopped" => "Database stopped",
        "database_queried" => "Query completed",
        "database_executed" => "Write completed",
        "tmux_succeeded" => "Succeeded",
        _ => return None,
    })
}

/// A tunnel or a database still connecting when its start answered, and the page that shows how it went.
fn starting(outcome: &str) -> Option<&'static str> {
    match outcome {
        "tunnel_starting" => Some("Tunnels"),
        "database_starting" => Some("Databases"),
        _ => None,
    }
}

/// Whether the entry is of a command that ran: its end is what it records.
fn ran_command(entry: &McpAuditEntry) -> bool {
    entry.outcome == "allowed" || (entry.outcome == "canceled" && entry.ended.is_some())
}

const NO_EXIT: &str = "No exit status was recorded.";

/// How a command that ran ended, and the sentence that says so.
fn ending(entry: &McpAuditEntry) -> ((Kind, String), String) {
    let failed = |label: &str, sentence: String| ((Kind::Failed, label.to_owned()), sentence);
    match entry.ended.as_deref() {
        Some("canceled") => {
            return failed(
                "Canceled while running",
                "Ran, then the request was canceled.".into(),
            );
        }
        Some("timed_out") => {
            return failed(
                "Timed out",
                "Ran until its time limit and was stopped.".into(),
            );
        }
        Some("truncated") => {
            return failed(
                "Output limit reached",
                "Ran until the output limit and was stopped.".into(),
            );
        }
        Some("disconnected") => {
            return failed(
                "Connection lost",
                "Ran, then the connection was lost.".into(),
            );
        }
        _ => {}
    }
    if entry.ended.as_deref() == Some("signaled") || entry.signal.is_some() {
        let sentence = match &entry.signal {
            Some(signal) => format!("Ran and was stopped by signal {}.", shown(signal)),
            None => "Ran and was stopped by a signal.".into(),
        };
        return failed("Stopped by signal", sentence);
    }
    match (entry.ended.as_deref(), entry.exit_code) {
        (_, Some(code)) if code != 0 => (
            (Kind::Failed, format!("Failed · exit {code}")),
            format!("Ran and exited with code {code}."),
        ),
        (Some("exited"), Some(0)) => (
            (Kind::Succeeded, "Succeeded".into()),
            "Ran and exited with code 0.".into(),
        ),
        _ => ((Kind::Unknown, "Result unavailable".into()), NO_EXIT.into()),
    }
}

/// What became of the request: what stopped it, else what it recorded. Nothing is inferred from a missing exit status.
pub(super) fn result(entry: &McpAuditEntry) -> (Kind, String) {
    let fixed = |kind, label: &str| (kind, label.to_owned());
    if matches!(entry.outcome.as_str(), "database_write_uncertain" | "tmux_write_uncertain") {
        return fixed(Kind::Unknown, "Write outcome uncertain");
    }
    if let Some(stop) = &entry.stop {
        return match stop.kind {
            McpStopKind::Refused => fixed(Kind::NotRun, "Refused by you"),
            McpStopKind::NoAnswer => fixed(Kind::NotRun, "No answer"),
            McpStopKind::Canceled => fixed(Kind::NotRun, "Canceled"),
            McpStopKind::NotAllowed => fixed(Kind::NotRun, "Not allowed"),
            McpStopKind::Error => fixed(Kind::Error, "Error"),
        };
    }
    if starting(&entry.outcome).is_some() {
        return fixed(Kind::Unknown, "Still connecting");
    }
    if let Some(label) = done(&entry.outcome) {
        return fixed(Kind::Succeeded, label);
    }
    if entry.outcome.contains("_not_") {
        return fixed(Kind::NotRun, "Not completed");
    }
    if ran_command(entry) {
        return ending(entry).0;
    }
    match entry.outcome.as_str() {
        "canceled" => fixed(Kind::NotRun, "Canceled"),
        "denied" => fixed(Kind::NotRun, "Denied"),
        "timed_out" => fixed(Kind::NotRun, "Timed out"),
        "error" => fixed(Kind::Error, "Error"),
        "failed" => fixed(Kind::Failed, "Failed"),
        _ => fixed(Kind::Unknown, "Result unavailable"),
    }
}

pub(super) fn action(entry: &McpAuditEntry) -> Action {
    let outcome = entry.outcome.as_str();
    if outcome.starts_with("scp_") {
        Action::Transfer
    } else if outcome.starts_with("tunnel_") {
        Action::Tunnel
    } else if outcome.starts_with("database_") {
        Action::Database
    } else if outcome.starts_with("tmux_") {
        Action::Tmux
    } else if outcome.starts_with("host_key_") {
        Action::ServerKey
    } else if outcome.starts_with("transport_")
        || matches!(
            outcome,
            "host_created"
                | "host_creation_not_completed"
                | "host_updated"
                | "host_update_not_completed"
        )
    {
        Action::Change
    } else {
        Action::Command
    }
}

/// The words of a title when it was done (succeeded, failed or unknown), when it did not run, and when it was an error.
type Columns = [&'static str; 3];

fn host_titles(outcome: &str) -> Option<Columns> {
    Some(match outcome {
        "host_created" | "host_creation_not_completed" => [
            "Created host ",
            "Proposed a new host ",
            "Could not create host ",
        ],
        "host_updated" | "host_update_not_completed" => [
            "Updated host ",
            "Proposed changes to host ",
            "Could not update host ",
        ],
        "transport_set" | "transport_not_set" => [
            "Saved the route of ",
            "Proposed a route for ",
            "Could not save the route of ",
        ],
        "transport_removed" | "transport_not_removed" => [
            "Removed the route of ",
            "Proposed removing the route of ",
            "Could not remove the route of ",
        ],
        "host_key_verified" | "host_key_not_verified" => [
            "Verified the server key of ",
            "Asked to verify the server key of ",
            "Could not verify the server key of ",
        ],
        _ => return None,
    })
}

/// The verb before "tunnel" or "database".
fn named_verbs(outcome: &str) -> Option<Columns> {
    let action = outcome
        .strip_prefix("tunnel_")
        .or_else(|| outcome.strip_prefix("database_"))?;
    Some(match action {
        "created" | "not_created" => ["Created", "Proposed", "Could not create"],
        "updated" | "not_updated" => ["Updated", "Proposed changes to", "Could not update"],
        "deleted" | "not_deleted" => ["Deleted", "Proposed deleting", "Could not delete"],
        "started" | "not_started" => ["Started", "Asked to start", "Could not start"],
        "starting" => ["Starting", "Asked to start", "Could not start"],
        "stopped" => ["Stopped", "Stopped", "Stopped"],
        "queried" | "not_queried" if outcome.starts_with("database_") => {
            ["Queried", "Asked to query", "Could not query"]
        }
        "executed" | "not_executed" if outcome.starts_with("database_") => {
            ["Wrote to", "Asked to write to", "Could not write to"]
        }
        "write_uncertain" if outcome.starts_with("database_") => [
            "Write outcome uncertain for",
            "Write outcome uncertain for",
            "Write outcome uncertain for",
        ],
        _ => return None,
    })
}

/// What the request was, by what became of it: the words before the host, and the host. An entry from before tunnels were named
/// apart has the tunnel in its alias; a database on its public IP is reached through no host, so its title ends with its name.
pub(super) fn title(entry: &McpAuditEntry, kind: Kind) -> (String, String) {
    let column = match kind {
        Kind::NotRun => 1,
        Kind::Error => 2,
        _ => 0,
    };
    let host = shown(&entry.alias);
    if action(entry) == Action::Tmux {
        let word = if entry.outcome == "tmux_write_uncertain" {
            "tmux write outcome uncertain on "
        } else {
            ["Completed a tmux operation on ", "Asked to use tmux on ", "Could not complete a tmux operation on "][column]
        };
        return (word.to_owned(), host);
    }
    if let Some(verbs) = named_verbs(&entry.outcome) {
        if action(entry) == Action::Database {
            let named = match &entry.database {
                Some(name) => format!("{} database {}", verbs[column], shown(name)),
                None => format!("{} database", verbs[column]),
            };
            return match entry.host_id {
                Some(_) => (format!("{named} through "), host),
                None => (named, String::new()),
            };
        }
        return match &entry.tunnel {
            Some(tunnel) => (
                format!("{} tunnel {} through ", verbs[column], shown(tunnel)),
                host,
            ),
            None => (format!("{} tunnel ", verbs[column]), host),
        };
    }
    let words = match entry.outcome.as_str() {
        "scp_uploaded" | "scp_not_uploaded" => [
            "Uploaded a file to ",
            "Asked to upload a file to ",
            "Could not upload a file to ",
        ],
        "scp_downloaded" | "scp_not_downloaded" => [
            "Downloaded a file from ",
            "Asked to download a file from ",
            "Could not download a file from ",
        ],
        outcome => host_titles(outcome).unwrap_or([
            "Ran a command on ",
            "Asked to run a command on ",
            "Could not run a command on ",
        ]),
    };
    (words[column].to_owned(), host)
}

/// How the request was reviewed, for its row; an entry from before reviews were recorded shows its mode.
fn review_label(entry: &McpAuditEntry) -> Option<&'static str> {
    match entry.review {
        Some(McpReview::Approved) => Some("Approved by you"),
        Some(McpReview::Refused) => Some("Refused by you"),
        Some(McpReview::NoAnswer) => Some("No answer"),
        Some(McpReview::AutoLog) => Some("Auto-log"),
        Some(McpReview::NotAsked) => None,
        None if entry.stop.is_some() => None,
        None if entry.mode == ApprovalMode::AutoLog => Some("Auto-log mode"),
        None => Some("Ask mode"),
    }
}

fn review_sentence(entry: &McpAuditEntry) -> &'static str {
    match entry.review {
        Some(McpReview::Approved) => "You approved it in Lunport’s window.",
        Some(McpReview::Refused) => "You refused it in Lunport’s window.",
        Some(McpReview::NoAnswer) => "Lunport’s window got no answer.",
        Some(McpReview::AutoLog) => match action(entry) {
            Action::Tunnel => "Auto-log: started without per-tunnel review.",
            _ if matches!(
                entry.outcome.as_str(),
                "database_queried" | "database_not_queried"
            ) =>
            {
                "Auto-log: queried without per-query review."
            }
            Action::Database => "Auto-log: started without per-database review.",
            Action::Transfer => "Auto-log: transferred without per-transfer review.",
            Action::Tmux => "Auto-log: read tmux without per-operation review.",
            _ => "Auto-log: ran without per-command review.",
        },
        Some(McpReview::NotAsked) => "This action has no approval step.",
        None if entry.stop.is_some() => "It stopped before its review.",
        None if entry.mode == ApprovalMode::AutoLog => "Recorded in Auto-log mode.",
        None => "Recorded in Ask mode.",
    }
}

/// What happened, in a sentence: how a command that ran ended, or what stopped the request and in which of Lunport's windows.
fn result_sentence(entry: &McpAuditEntry, kind: Kind, label: &str) -> String {
    if entry.outcome == "tmux_write_uncertain" {
        return "The write may have completed. Check tmux before acting again. Lunport did not retry it.".into();
    }
    if entry.outcome == "database_write_uncertain" {
        return "The write may have completed. Check the database before retrying. Lunport did not retry it.".into();
    }
    if let Some(stop) = &entry.stop {
        if stop.kind == McpStopKind::NotAllowed {
            return "This host is not allowed for AI access.".into();
        }
        let window = stop.window.map(|window| match window {
            McpWindow::Approval => "the approval window",
            McpWindow::ServerKey => "the server key window",
            McpWindow::Credentials => "the credentials window",
            McpWindow::Sudo => "the sudo authorization window",
            McpWindow::Grant => "the Request a grant window",
        });
        return match window {
            Some(window) => format!("{label} in {window}."),
            None => format!("{label}."),
        };
    }
    if let Some(page) = starting(&entry.outcome) {
        return format!(
            "Still connecting when Lunport answered; the {page} page shows how it went."
        );
    }
    if ran_command(entry) {
        return ending(entry).1;
    }
    if kind == Kind::Unknown {
        return NO_EXIT.into();
    }
    format!("{label}.")
}

/// How long the request took, from its request to its completion; nothing unless both times are known and in order.
fn duration(entry: &McpAuditEntry) -> Option<String> {
    let (at, completed) = (entry.at_ms, entry.completed_at_ms);
    if at == 0 || completed <= at {
        return None;
    }
    let ms = completed - at;
    Some(if ms < 100 {
        "took under 0.1 s".into()
    } else if ms < 10_000 {
        format!("took {:.1} s", ms as f64 / 1000.)
    } else {
        let seconds = (ms as f64 / 1000.).round() as u64;
        if seconds < 60 {
            format!("took {seconds} s")
        } else {
            format!("took {} min {} s", seconds / 60, seconds % 60)
        }
    })
}

/// The AI client as Lunport observed it (the requester chain), never what the client says of itself.
fn observed_client(entry: &McpAuditEntry) -> String {
    let observed: Vec<_> = entry
        .requested_by
        .iter()
        .filter(|name| name.as_str() != "Unknown")
        .map(|name| shown(name))
        .collect();
    if observed.is_empty() {
        "An unidentified AI client".into()
    } else {
        observed.join(" → ")
    }
}

/// What the host filter tells hosts apart by: the host's id, or the alias of an entry that recorded none.
fn host_key(entry: &McpAuditEntry) -> String {
    entry
        .host_id
        .clone()
        .unwrap_or_else(|| format!("alias:{}", entry.alias))
}

/// Whether the entry names a host. A database on its public IP is reached through none.
fn names_host(entry: &McpAuditEntry) -> bool {
    entry.host_id.is_some() || (!entry.alias.is_empty() && entry.database.is_none())
}

/// When the entry happened, as the page orders and groups it: its completion, else its request.
pub(super) fn entry_time(entry: &McpAuditEntry) -> u64 {
    if entry.completed_at_ms > 0 {
        entry.completed_at_ms
    } else {
        entry.at_ms
    }
}

/// Text from the library or a client, with anything that could hide in it written out: control characters, and the marks that
/// are not drawn but change how the text around them reads. Quotes and other printable characters stay as they are.
pub(super) fn shown(text: &str) -> String {
    let mut written = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control()
            || matches!(
                character,
                '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}'
            )
        {
            written.extend(character.escape_debug());
        } else {
            written.push(character);
        }
    }
    written
}

/// What narrows the page, apart from the search.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Filters {
    client: Option<String>,
    host: Option<String>,
    action: Option<Action>,
    kind: Option<Kind>,
}

/// Whether the entry passes every filter (the result chip too, unless `ignore_kind`).
fn matches(entry: &McpAuditEntry, search: &str, filters: &Filters, ignore_kind: bool) -> bool {
    if filters
        .client
        .as_ref()
        .is_some_and(|client| *client != observed_client(entry))
        || filters
            .host
            .as_ref()
            .is_some_and(|host| *host != host_key(entry))
        || filters.action.is_some_and(|wanted| action(entry) != wanted)
    {
        return false;
    }
    let (kind, _) = result(entry);
    if !ignore_kind && filters.kind.is_some_and(|wanted| wanted != kind) {
        return false;
    }
    let search = search.trim().to_lowercase();
    if search.is_empty() {
        return true;
    }
    let (before, host) = title(entry, kind);
    [
        entry.command.as_str(),
        &entry.alias,
        entry.tunnel.as_deref().unwrap_or(""),
        entry.database.as_deref().unwrap_or(""),
        &observed_client(entry),
        &format!("{before}{host}"),
    ]
    .into_iter()
    .any(|text| text.to_lowercase().contains(&search))
}

/// One of a filter's choices: what it reads, and the value it chooses (`None`: all).
#[derive(Clone)]
struct Choice<T>(SharedString, Option<T>);

impl<T: Clone + 'static> SelectItem for Choice<T> {
    type Value = Option<T>;
    fn title(&self) -> SharedString {
        self.0.clone()
    }
    fn value(&self) -> &Option<T> {
        &self.1
    }
}

type Picker<T> = Entity<SelectState<Vec<Choice<T>>>>;

pub(super) struct Activity {
    busy: bool,
    polling: bool,
    revision: Option<u64>,
    entries: Vec<McpAuditEntry>,
    audit_error: Option<String>,
    load_error: Option<String>,
    shown: usize,
    expanded: HashSet<String>,
    /// The entry whose command was copied last.
    copied: Option<String>,
    filters: Filters,
    search: Entity<InputState>,
    clients: Picker<String>,
    hosts: Picker<String>,
    actions: Picker<usize>,
    /// The clients and hosts the filters offer now.
    offered: (Vec<String>, Vec<(String, String)>),
    /// The library's hosts by id, with their names: an entry whose host is among them links to it.
    library: HashMap<String, String>,
    /// A preview's entries, which the log does not replace.
    fixed: bool,
    _subscriptions: Vec<Subscription>,
}

fn picker<T: Clone + 'static>(
    all: &'static str,
    options: impl IntoIterator<Item = (String, T)>,
    window: &mut Window,
    cx: &mut Context<Activity>,
) -> Picker<T> {
    let items = std::iter::once(Choice(all.into(), None))
        .chain(
            options
                .into_iter()
                .map(|(label, value)| Choice(label.into(), Some(value))),
        )
        .collect::<Vec<_>>();
    cx.new(|cx| SelectState::new(items, Some(IndexPath::new(0)), window, cx))
}

impl Activity {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx
            .new(|cx| InputState::new(window, cx).placeholder("Search actions, hosts or clients…"));
        let clients = picker("All clients", [], window, cx);
        let hosts = picker("All hosts", [], window, cx);
        let actions = picker(
            "All actions",
            ACTIONS
                .iter()
                .enumerate()
                .map(|(index, (_, label))| ((*label).to_owned(), index)),
            window,
            cx,
        );
        let subscriptions = vec![
            cx.subscribe(&search, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.shown = PAGE;
                    cx.notify();
                }
            }),
            cx.subscribe(
                &clients,
                |this, _, event: &SelectEvent<Vec<Choice<String>>>, cx| {
                    let SelectEvent::Confirm(value) = event;
                    this.filters.client = value.clone().flatten();
                    this.shown = PAGE;
                    cx.notify();
                },
            ),
            cx.subscribe(
                &hosts,
                |this, _, event: &SelectEvent<Vec<Choice<String>>>, cx| {
                    let SelectEvent::Confirm(value) = event;
                    this.filters.host = value.clone().flatten();
                    this.shown = PAGE;
                    cx.notify();
                },
            ),
            cx.subscribe(
                &actions,
                |this, _, event: &SelectEvent<Vec<Choice<usize>>>, cx| {
                    let SelectEvent::Confirm(value) = event;
                    this.filters.action = value.flatten().map(|index| ACTIONS[index].0);
                    this.shown = PAGE;
                    cx.notify();
                },
            ),
        ];
        let mut panel = Self {
            busy: false,
            polling: false,
            revision: None,
            entries: vec![],
            audit_error: None,
            load_error: None,
            shown: PAGE,
            expanded: HashSet::new(),
            copied: None,
            filters: Filters::default(),
            search,
            clients,
            hosts,
            actions,
            offered: Default::default(),
            library: HashMap::new(),
            fixed: false,
            _subscriptions: subscriptions,
        };
        #[cfg(debug_assertions)]
        if let Some(state) = preview::document().filter(|state| state.starts_with("activity-")) {
            preview::apply(&mut panel, &state);
            return panel;
        }
        panel.reload(cx);
        panel
    }

    fn reload(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.fixed {
            return;
        }
        let Some(core) = cx.global::<Settings>().owner.clone() else {
            return;
        };
        self.busy = true;
        let since = self.revision;
        // The library's hosts are read with the log, so that a host removed meanwhile is no longer linked.
        let read = cx.background_executor().spawn(async move {
            let hosts = core.snapshot().ok().map(|snapshot| {
                snapshot
                    .hosts
                    .into_iter()
                    .map(|host| (host.id, host.draft.alias))
                    .collect::<HashMap<_, _>>()
            });
            (core.saved_ai_activity(since), hosts)
        });
        cx.spawn(async move |view, cx| {
            let (log, hosts) = read.await;
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                if let Some(hosts) = hosts {
                    this.library = hosts;
                }
                match log {
                    Ok(log) => {
                        this.load_error = None;
                        this.audit_error = log.audit_error;
                        this.revision = Some(log.revision);
                        // An unchanged log keeps the list, the filters and the opened entries where they are.
                        if let Some(entries) = log.entries {
                            this.entries = entries;
                        }
                    }
                    Err(error) => this.load_error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Offers the clients and hosts the entries name, and the one chosen even after its last entry is gone.
    fn offer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut clients: Vec<String> = self.entries.iter().map(observed_client).collect();
        clients.extend(self.filters.client.clone());
        clients.sort();
        clients.dedup();
        let mut hosts: Vec<(String, String)> = vec![];
        let mut add = |key: String, label: String| {
            if !hosts.iter().any(|(known, _)| *known == key) {
                hosts.push((key, label));
            }
        };
        // A host still in the library goes by its name there, which may have changed since the entry was recorded.
        for entry in self.entries.iter().filter(|entry| names_host(entry)) {
            let key = host_key(entry);
            let label = shown(self.library.get(&key).unwrap_or(&entry.alias));
            add(key, label);
        }
        if let Some(chosen) = self.filters.host.clone() {
            let label = shown(chosen.trim_start_matches("alias:"));
            add(chosen, label);
        }
        hosts.sort_by(|a, b| a.1.cmp(&b.1));
        if self.offered == (clients.clone(), hosts.clone()) {
            return;
        }
        let refill = |picker: &Picker<String>,
                      all: &'static str,
                      options: Vec<(String, String)>,
                      chosen: Option<String>,
                      window: &mut Window,
                      cx: &mut Context<Self>| {
            let index = chosen
                .and_then(|chosen| options.iter().position(|(value, _)| *value == chosen))
                .map_or(0, |position| position + 1);
            let items = std::iter::once(Choice(all.into(), None))
                .chain(
                    options
                        .into_iter()
                        .map(|(value, label)| Choice(label.into(), Some(value))),
                )
                .collect();
            picker.update(cx, |state, cx| {
                state.set_items(items, window, cx);
                state.set_selected_index(Some(IndexPath::new(index)), window, cx);
            });
        };
        refill(
            &self.clients,
            "All clients",
            clients
                .iter()
                .map(|name| (name.clone(), name.clone()))
                .collect(),
            self.filters.client.clone(),
            window,
            cx,
        );
        refill(
            &self.hosts,
            "All hosts",
            hosts.clone(),
            self.filters.host.clone(),
            window,
            cx,
        );
        self.offered = (clients, hosts);
    }

    fn clear_filters(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.filters = Filters::default();
        self.shown = PAGE;
        self.search
            .update(cx, |input, cx| input.set_value("", window, cx));
        for picker in [&self.clients, &self.hosts] {
            picker.update(cx, |state, cx| {
                state.set_selected_index(Some(IndexPath::new(0)), window, cx)
            });
        }
        self.actions.update(cx, |state, cx| {
            state.set_selected_index(Some(IndexPath::new(0)), window, cx)
        });
        cx.notify();
    }

    fn chips(&self, search: &str, cx: &mut Context<Self>) -> Div {
        let mut counts = [0usize; 5];
        for entry in self
            .entries
            .iter()
            .filter(|entry| matches(entry, search, &self.filters, true))
        {
            counts[0] += 1;
            if let Some(position) = CHIPS
                .iter()
                .position(|(kind, _)| *kind == Some(result(entry).0))
            {
                counts[position] += 1;
            }
        }
        let mut row = div().flex().flex_wrap().gap(rems(0.5));
        for (index, (kind, label)) in CHIPS.into_iter().enumerate() {
            let chosen = self.filters.kind == kind;
            row = row.child(
                chip(index, label, counts[index], chosen, cx).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.filters.kind = kind;
                        this.shown = PAGE;
                        cx.notify();
                    },
                )),
            );
        }
        row
    }

    fn entry(
        &self,
        key: String,
        entry: &McpAuditEntry,
        now: u64,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = cx.theme();
        let (muted, border, card_ground) = (theme.muted_foreground, theme.border, theme.group_box);
        let (kind, label) = result(entry);
        let (symbol, color) = match kind {
            Kind::Succeeded => ("circle-check", theme.success),
            Kind::Failed => ("circle-x", theme.danger),
            Kind::NotRun => ("ban", theme.warning),
            Kind::Error => ("triangle-alert", theme.danger),
            Kind::Unknown => ("circle-help", muted),
        };
        let mono = ui::mono(cx);
        let expanded = self.expanded.contains(&key);
        let time = recorded_time(entry_time(entry), now);
        let meta = [
            Some(observed_client(entry)),
            review_label(entry).map(str::to_owned),
            time.as_ref().map(|time| time.clock.clone()),
            duration(entry),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ");
        let (before, host) = title(entry, kind);
        let small = |text: String| {
            div()
                .text_size(rems(0.75))
                .line_height(relative(1.5))
                .text_color(muted)
                .child(text)
        };
        let id = |name: &str| ElementId::Name(SharedString::from(format!("{name}-{key}")));
        let toggle = key.clone();
        let header = div()
            .id(id("activity-entry"))
            .flex()
            .items_start()
            .gap(rems(0.75))
            .px(rems(0.75))
            .py(rems(0.625))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                if !this.expanded.remove(&toggle) {
                    this.expanded.insert(toggle.clone());
                }
                cx.notify();
            }))
            .child(
                div()
                    .flex_none()
                    .mt(rems(0.125))
                    .child(ui::icon(symbol).size(rems(1.)).text_color(color)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(rems(0.25))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .text_size(rems(0.875))
                            .line_height(relative(1.43))
                            .font_weight(FontWeight::MEDIUM)
                            .child(before)
                            .child(match self.library_host(entry) {
                                Some(host_id) => host_link(id("activity-host-link"), host, host_id, cx)
                                    .into_any_element(),
                                None => div().child(host).into_any_element(),
                            }),
                    )
                    .when(!entry.command.is_empty(), |column| {
                        column.child(small(shown(&entry.command)).truncate().font_family(mono))
                    })
                    .children(
                        entry
                            .stop
                            .as_ref()
                            .and_then(|stop| stop.reason.as_deref())
                            .map(|reason| small(shown(reason))),
                    )
                    .child(small(meta)),
            )
            .child(tinted_badge(
                label.clone(),
                (kind != Kind::Unknown).then_some(color),
                cx,
            ))
            .child(
                div().flex_none().p(rems(0.25)).m(rems(-0.25)).child(
                    ui::icon(if expanded {
                        "chevron-up"
                    } else {
                        "chevron-down"
                    })
                    .size(rems(1.))
                    .text_color(muted),
                ),
            );
        let mut card = div()
            .min_w_0()
            .flex()
            .flex_col()
            .border_1()
            .border_color(border)
            .rounded(rems(0.5))
            .bg(card_ground)
            .child(header);
        if expanded {
            card = card.child(self.details(&key, entry, kind, &label, now, cx));
        }
        card.into_any_element()
    }

    fn details(
        &self,
        key: &str,
        entry: &McpAuditEntry,
        kind: Kind,
        label: &str,
        now: u64,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme();
        let muted = theme.muted_foreground;
        let action = action(entry);
        let (command, transfer) = (action == Action::Command, action == Action::Transfer);
        let tmux = action == Action::Tmux;
        let sql = action == Action::Database
            && matches!(
                entry.outcome.as_str(),
                "database_queried"
                    | "database_not_queried"
                    | "database_executed"
                    | "database_not_executed"
                    | "database_write_uncertain"
            );
        let mono = ui::mono(cx);
        let row = |name: &'static str, value: AnyElement| {
            div()
                .flex()
                .items_start()
                .gap(rems(1.))
                .child(
                    div()
                        .flex_none()
                        .w(rems(DETAIL_LABEL))
                        .text_color(muted)
                        .child(name),
                )
                .child(div().flex_1().min_w_0().child(value))
        };
        let text = |value: String| div().child(value).into_any_element();
        let code = |value: String| {
            div()
                .font_family(mono.clone())
                .child(value)
                .into_any_element()
        };
        let when = |ms: u64| {
            recorded_time(ms, now).map_or_else(|| "Time unavailable".to_owned(), |time| time.full)
        };
        let mut grid = div().flex().flex_col().gap(rems(0.375));
        if !entry.command.is_empty() {
            let lines = shown(&entry.command);
            grid = grid.child(row(
                if sql {
                    "SQL"
                } else if transfer {
                    "Transfer paths"
                } else if tmux {
                    "tmux operation"
                } else {
                    "Command"
                },
                div()
                    .font_family(mono.clone())
                    .child(lines)
                    .into_any_element(),
            ));
        }
        grid = grid
            .child(row("Result", text(result_sentence(entry, kind, label))))
            .child(row("Review", text(review_sentence(entry).to_owned())));
        if sql {
            if let Some(rows) = entry.rows_returned {
                grid = grid.child(row("Rows returned", text(rows.to_string())));
            }
            if let Some(rows) = entry.rows_affected {
                grid = grid.child(row("Rows affected", text(rows.to_string())));
            }
        }
        if entry.at_ms > 0 {
            grid = grid.child(row("Requested", text(when(entry.at_ms))));
        }
        grid = grid
            .child(row("Completed", text(when(entry.completed_at_ms))))
            .child(row("Request ID", code(shown(&entry.id))));
        if names_host(entry) {
            grid = grid.child(row(
                "Host ID",
                match &entry.host_id {
                    Some(id) => code(shown(id)),
                    None => text("Not recorded".into()),
                },
            ));
        }
        if command {
            grid = grid
                .child(row(
                    "Termination",
                    text(entry.ended.as_deref().map_or("Not recorded".into(), shown)),
                ))
                .child(row(
                    "Exit code",
                    text(
                        entry
                            .exit_code
                            .map_or("Not reported".into(), |code| code.to_string()),
                    ),
                ));
            if let Some(signal) = &entry.signal {
                grid = grid.child(row("Signal", text(shown(signal))));
            }
        }
        grid = grid.child(row("Recorded outcome", text(shown(&entry.outcome))));
        let mut details = div()
            .flex()
            .flex_col()
            .gap(rems(0.75))
            .px(rems(0.75))
            .py(rems(0.75))
            .border_t_1()
            .border_color(theme.border)
            .text_size(rems(0.75))
            .line_height(relative(1.5))
            .child(grid)
            .child(attribution(entry, cx));
        let mut buttons = div().flex().flex_wrap().gap(rems(0.5));
        if names_host(entry) {
            let show = ui::small_button(
                ElementId::Name(format!("activity-host-{key}").into()),
                Some("server"),
                "Show host",
            )
            .outline();
            buttons = buttons.child(match self.library_host(entry) {
                Some(id) => show
                    .on_click(move |_, _, cx| crate::connections::show_host_in_library(id.clone(), cx))
                    .into_any_element(),
                None => show.disabled(true).tooltip(HOST_GONE).into_any_element(),
            });
        }
        if !entry.command.is_empty() {
            let copied = self.copied.as_deref() == Some(key);
            let copy = entry.command.clone();
            let key = key.to_owned();
            buttons = buttons.child(
                    ui::small_button(
                        ElementId::Name(format!("activity-copy-{key}").into()),
                        Some(if copied { "check" } else { "copy" }),
                        match (copied, sql, transfer, tmux) {
                            (true, true, _, _) => "SQL copied",
                            (true, _, true, _) => "Transfer paths copied",
                            (true, _, _, true) => "Operation copied",
                            (true, _, _, _) => "Command copied",
                            (_, true, _, _) => "Copy SQL",
                            (_, _, true, _) => "Copy transfer paths",
                            (_, _, _, true) => "Copy operation",
                            _ => "Copy command",
                        },
                    )
                    .outline()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(copy.clone()));
                        this.copied = Some(key.clone());
                        cx.notify();
                    })),
            );
        }
        if names_host(entry) || !entry.command.is_empty() {
            details = details.child(buttons);
        }
        details
    }

    /// The id of the entry's host when the host is still in the library.
    fn library_host(&self, entry: &McpAuditEntry) -> Option<String> {
        entry
            .host_id
            .clone()
            .filter(|id| self.library.contains_key(id))
    }
}

/// Who asked for the request: the process chain Lunport observed, and what the client says of itself.
fn attribution(entry: &McpAuditEntry, cx: &Context<Activity>) -> Div {
    // What a client says of itself is never an identity claim; it is shortened again where it is shown.
    let claimed = |value: &Option<String>| {
        value
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(|value| shown(&value.chars().take(100).collect::<String>()))
    };
    let info = &entry.client_info;
    let client = [
        claimed(&info.title),
        claimed(&info.name),
        claimed(&info.version),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" · ");
    let requester = if entry.requested_by.is_empty() {
        "Unknown".to_owned()
    } else {
        entry
            .requested_by
            .iter()
            .map(|name| shown(name))
            .collect::<Vec<_>>()
            .join(" → ")
    };
    let id = entry
        .requester_id
        .as_deref()
        .map(|id| format!(" · {}", shown(id)))
        .unwrap_or_default();
    div()
        .flex()
        .flex_col()
        .gap(rems(0.25))
        .text_color(cx.theme().muted_foreground)
        .child(format!("Observed requester: {requester}{id}"))
        .child(format!(
            "Self-reported client: {}",
            if client.is_empty() {
                "Unknown"
            } else {
                &client
            }
        ))
}

/// An entry's host in its title, which shows that host's details in the library window: underlined in the primary colour under
/// the pointer. The click is not one on the entry, which would open or close it.
fn host_link(element: ElementId, host: String, id: String, cx: &App) -> gpui::Stateful<Div> {
    let primary = cx.theme().primary;
    div()
        .id(element)
        .cursor_pointer()
        .rounded(rems(0.2))
        .group(ui::HOVER)
        .on_click(move |_, _, cx| {
            cx.stop_propagation();
            crate::connections::show_host_in_library(id.clone(), cx);
        })
        .child(ui::hover_restyle(move |link| link.text_color(primary).underline(), move |_| host.clone()))
}

/// A badge in the colour of what became of a request: a faint ground and line of that colour, or a plain line without one.
fn tinted_badge(label: String, color: Option<Hsla>, cx: &App) -> Div {
    let theme = cx.theme();
    let clear = gpui::transparent_black();
    let (line, ground, text) = match color {
        Some(color) => (color.opacity(0.25), color.opacity(0.10), color),
        None => (theme.border, clear, theme.muted_foreground),
    };
    div()
        .flex_none()
        .h(rems(1.25))
        .px(rems(0.5))
        .flex()
        .items_center()
        .border_1()
        .border_color(line)
        .rounded(rems(1.3))
        .bg(ground)
        .text_size(rems(0.75))
        .line_height(relative(1.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(text)
        .child(label)
}

/// One of the filters' selects, at the width and height the web interface gives them.
fn filter_select<S: Styled + IntoElement>(select: S) -> Div {
    div()
        .flex_none()
        .w(rems(11.))
        .child(select.w_full().h(rems(2.25)).text_size(rems(0.875)))
}

/// One of the result filters: a rounded chip with its count, filled with the primary colour when chosen.
fn chip(
    index: usize,
    label: &'static str,
    count: usize,
    chosen: bool,
    cx: &App,
) -> gpui::Stateful<Div> {
    let theme = cx.theme();
    let (foreground, hover) = (theme.foreground, theme.muted);
    let text = if chosen {
        theme.primary_foreground
    } else {
        theme.muted_foreground
    };
    div()
        .id(ElementId::NamedInteger(
            "activity-result".into(),
            index as u64,
        ))
        .h(rems(1.75))
        .px(rems(0.75))
        .flex()
        .items_center()
        .gap(rems(0.375))
        .border_1()
        .rounded_full()
        .cursor_pointer()
        .text_size(rems(0.75))
        .font_weight(FontWeight::MEDIUM)
        .text_color(text)
        .when(chosen, |chip| {
            chip.border_color(theme.primary).bg(theme.primary)
        })
        .when(!chosen, |chip| chip.border_color(theme.border).hover(move |chip| chip.bg(hover)))
        .group(ui::HOVER)
        .child(ui::hover_tint((!chosen).then_some(foreground), move || label))
        .child(
            div()
                .text_color(ui::mix(text, gpui::transparent_black(), 0.8))
                .child(count.to_string()),
        )
}

/// What the page shows in place of a list: a dashed box around a symbol, a heading, a line and what to do next.
fn empty_box(
    icon: &str,
    heading: &'static str,
    hint: &'static str,
    button: AnyElement,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    div()
        .flex()
        .flex_col()
        .items_center()
        .gap(rems(0.75))
        .px(rems(1.5))
        .py(rems(3.5))
        .border_1()
        .border_dashed()
        .border_color(theme.border)
        .rounded(rems(0.7))
        .child(
            ui::icon(icon)
                .size(rems(1.75))
                .text_color(theme.muted_foreground),
        )
        .child(div().font_weight(FontWeight::MEDIUM).child(heading))
        .child(
            div()
                .max_w(rems(24.))
                .text_center()
                .text_size(rems(0.875))
                .line_height(relative(1.43))
                .text_color(theme.muted_foreground)
                .child(hint),
        )
        .child(button)
}

impl Render for Activity {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.polling && !self.fixed {
            self.polling = true;
            cx.spawn(async move |view, cx| {
                loop {
                    cx.background_executor().timer(REFRESH).await;
                    if view.update(cx, |this, cx| this.reload(cx)).is_err() {
                        break;
                    }
                }
            })
            .detach();
        }
        self.offer(window, cx);
        let theme = cx.theme();
        let muted = theme.muted_foreground;
        let loaded = self.revision.is_some();
        let mut page = ui::page("ai-activity").child(ui::page_header(
            "AI activity",
            loaded.then_some(self.entries.len()),
            Some("What AI clients did through Lunport, newest first. Output and authentication answers are never recorded.".into()),
            None,
            cx,
        ));
        if let Some(error) = &self.audit_error {
            page = page.child(ui::alert(
                format!(
                    "Audit persistence error: {}. Completed commands are not retried.",
                    shown(error)
                ),
                None,
                cx,
            ));
        }
        if let Some(error) = &self.load_error {
            page = page.child(ui::alert(
                format!("AI activity could not be loaded. {}", shown(error)),
                Some(
                    ui::small_button("activity-retry", None, "Retry")
                        .ghost()
                        .on_click(cx.listener(|this, _, _, cx| this.reload(cx)))
                        .into_any_element(),
                ),
                cx,
            ));
        }
        if !loaded {
            if self.busy {
                page = page.child(
                    div()
                        .py(rems(3.))
                        .text_center()
                        .text_size(rems(0.875))
                        .text_color(muted)
                        .child("Loading AI activity…"),
                );
            }
            return page;
        }
        if self.entries.is_empty() {
            return page.child(empty_box(
                "bot",
                "No AI activity yet",
                "Commands, file transfers, tunnels, databases, host and route changes and server key checks that AI clients ask Lunport for appear here with their results.",
                ui::button("activity-set-up", None, "Set up AI access")
                    .outline()
                    .on_click(|_, _, cx| crate::settings::open_ai_access(cx))
                    .into_any_element(),
                cx,
            ));
        }
        let search = self.search.read(cx).value().to_string();
        let filters = div()
            .flex()
            .flex_col()
            .gap(rems(0.75))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(rems(0.75))
                    .child(
                        div()
                            .flex_1()
                            .min_w(rems(12.))
                            .child(ui::search_field(&self.search, cx)),
                    )
                    .child(filter_select(Select::new(&self.clients)))
                    .child(filter_select(Select::new(&self.hosts)))
                    .child(filter_select(Select::new(&self.actions))),
            )
            .child(self.chips(&search, cx));
        page = page.child(filters);
        let visible: Vec<(String, &McpAuditEntry)> = {
            // Request ids are local to a process: an entry is told apart by its id and how many with that id came before it.
            let mut seen = std::collections::HashMap::<&str, usize>::new();
            self.entries
                .iter()
                .map(|entry| {
                    let count = seen.entry(entry.id.as_str()).or_default();
                    *count += 1;
                    (format!("{}#{count}", entry.id), entry)
                })
                .filter(|(_, entry)| matches(entry, &search, &self.filters, false))
                .collect()
        };
        if visible.is_empty() {
            page = page.child(empty_box(
                "search",
                "No activity matches these filters",
                "Try another client, host or result.",
                ui::button("activity-clear", None, "Clear filters")
                    .outline()
                    .on_click(cx.listener(|this, _, window, cx| this.clear_filters(window, cx)))
                    .into_any_element(),
                cx,
            ));
        } else {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            // Consecutive entries of the same day under that day's heading; the entries are newest first already.
            let mut groups: Vec<(String, Vec<AnyElement>)> = vec![];
            for (key, entry) in visible.iter().take(self.shown) {
                let day = recorded_time(entry_time(entry), now).map_or_else(
                    || "Time unavailable".to_owned(),
                    |time: RecordedTime| time.day,
                );
                let card = self.entry(key.clone(), entry, now, cx);
                match groups.last_mut() {
                    Some((label, cards)) if *label == day => cards.push(card),
                    _ => groups.push((day, vec![card])),
                }
            }
            let mut list = div().flex().flex_col().gap(rems(1.25));
            for (day, cards) in groups {
                list = list.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(rems(0.5))
                        .child(
                            div()
                                .text_size(rems(0.75))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(muted)
                                .child(day.to_uppercase()),
                        )
                        .child(div().flex().flex_col().gap(rems(0.5)).children(cards)),
                );
            }
            if visible.len() > self.shown {
                list = list.child(
                    div().flex().justify_center().child(
                        ui::button("activity-more", None, "Show 100 more")
                            .outline()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.shown += PAGE;
                                cx.notify();
                            })),
                    ),
                );
            }
            page = page.child(list);
        }
        page.child(
            div()
                .text_center()
                .text_size(rems(0.75))
                .text_color(muted)
                .child("Lunport keeps the latest 1,000 AI entries on this computer."),
        )
    }
}

/// The page with synthetic entries, for the preview: `activity-entries`, `activity-expanded`, `activity-host` (an entry whose host
/// is in the library, opened), `activity-host-gone` (one whose host is no longer there) and `activity-filtered`.
#[cfg(debug_assertions)]
mod preview {
    use super::*;
    use lunport_service::mcp::{McpClientInfo, McpStop};

    /// The document the preview was started on.
    pub(super) fn document() -> Option<String> {
        let mut args = std::env::args().skip_while(|arg| arg != "--preview");
        args.next()?;
        args.next()
    }

    /// The hosts of the preview library, which a preview does not read.
    const WEB_1: &str = "00000000000000a1";
    const WEB_2: &str = "00000000000000a2";

    pub(super) fn apply(panel: &mut Activity, state: &str) {
        panel.fixed = true;
        panel.revision = Some(0);
        panel.entries = entries();
        panel.library = HashMap::from([
            (WEB_1.to_owned(), "web-1".to_owned()),
            (WEB_2.to_owned(), "web-2".to_owned()),
        ]);
        match state {
            "activity-expanded" => {
                panel.expanded.insert("preview-uptime#1".into());
            }
            // The newest entry opened, whose host is in the library: its title links to it and Show host opens it.
            "activity-host" => {
                panel.expanded.insert("preview-tunnel#1".into());
            }
            // A host the library no longer has: its title is not a link and Show host is unavailable.
            "activity-host-gone" => {
                panel.filters.kind = Some(Kind::NotRun);
                panel.expanded.insert("preview-host#1".into());
            }
            "activity-filtered" => {
                panel.filters.kind = Some(Kind::NotRun);
            }
            _ => {}
        }
    }

    fn entries() -> Vec<McpAuditEntry> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let minutes = |count: u64| now.saturating_sub(count * 60_000);
        let day = 24 * 60;
        let entry = |id: &str, alias: &str, command: &str, outcome: &str, ago: u64, took: u64| {
            McpAuditEntry {
                client: "mcp".into(),
                id: id.into(),
                host_id: match alias {
                    "" => None,
                    "web-1" => Some(WEB_1.into()),
                    "web-2" => Some(WEB_2.into()),
                    _ => Some("00000000000000a9".into()),
                },
                alias: alias.into(),
                command: command.into(),
                outcome: outcome.into(),
                requested_by: vec!["Terminal".into(), "Claude Code".into()],
                requester_id: Some("4242".into()),
                client_info: McpClientInfo {
                    name: Some("claude-code".into()),
                    title: Some("Claude Code".into()),
                    version: Some("1".into()),
                },
                at_ms: minutes(ago) - took,
                completed_at_ms: minutes(ago),
                review: Some(McpReview::Approved),
                ..Default::default()
            }
        };
        let stop = |kind, window, reason: &str| {
            Some(McpStop {
                kind,
                window,
                reason: Some(reason.into()),
            })
        };
        vec![
            McpAuditEntry {
                tunnel: Some("Database".into()),
                review: Some(McpReview::AutoLog),
                mode: ApprovalMode::AutoLog,
                ..entry("preview-tunnel", "web-1", "", "tunnel_started", 4, 2_400)
            },
            McpAuditEntry {
                stop: stop(McpStopKind::Error, None, "Connection refused (os error 61)"),
                ..entry("preview-df", "web-2", "df -h /var", "allowed", 11, 3_100)
            },
            McpAuditEntry {
                ended: Some("exited".into()),
                exit_code: Some(3),
                ..entry(
                    "preview-nginx",
                    "web-1",
                    "systemctl status nginx",
                    "allowed",
                    19,
                    900,
                )
            },
            McpAuditEntry {
                ended: Some("exited".into()),
                exit_code: Some(0),
                ..entry("preview-uptime", "web-1", "uptime", "allowed", 28, 1_200)
            },
            McpAuditEntry {
                database: Some("Orders".into()),
                host_id: None,
                rows_returned: Some(1),
                review: Some(McpReview::AutoLog),
                mode: ApprovalMode::AutoLog,
                requested_by: vec!["Terminal".into(), "Codex".into()],
                ..entry(
                    "preview-query",
                    "",
                    "select count(*) from orders",
                    "database_queried",
                    35,
                    600,
                )
            },
            McpAuditEntry {
                tunnel: Some("Metrics".into()),
                review: Some(McpReview::AutoLog),
                mode: ApprovalMode::AutoLog,
                ..entry(
                    "preview-metrics",
                    "web-2",
                    "",
                    "tunnel_starting",
                    day + 60,
                    90_000,
                )
            },
            McpAuditEntry {
                stop: stop(
                    McpStopKind::Refused,
                    Some(McpWindow::ServerKey),
                    "The server key of web-2 was denied in Lunport's trust window; nothing was saved.",
                ),
                ..entry(
                    "preview-release",
                    "web-2",
                    "cat /etc/os-release",
                    "allowed",
                    day + 90,
                    14_000,
                )
            },
            McpAuditEntry {
                host_id: None,
                review: Some(McpReview::NoAnswer),
                stop: stop(
                    McpStopKind::NoAnswer,
                    Some(McpWindow::Approval),
                    "Host creation approval timed out.",
                ),
                ..entry(
                    "preview-host",
                    "web-3",
                    "",
                    "host_creation_not_completed",
                    day + 120,
                    120_000,
                )
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lunport_service::mcp::McpStop;

    fn entry(outcome: &str) -> McpAuditEntry {
        McpAuditEntry {
            id: outcome.into(),
            alias: "web-1".into(),
            command: "uptime".into(),
            outcome: outcome.into(),
            ..Default::default()
        }
    }

    #[test]
    fn text_keeps_its_quotes_and_writes_out_what_would_hide() {
        assert_eq!(shown("Lunport's \"key\""), "Lunport's \"key\"");
        assert_eq!(shown("web-1\nweb-2\u{202e}"), "web-1\\nweb-2\\u{202e}");
    }

    fn only(kind: Option<Kind>, action: Option<Action>) -> Filters {
        Filters {
            kind,
            action,
            ..Default::default()
        }
    }

    #[test]
    fn a_request_is_named_by_what_stopped_it_or_what_it_recorded() {
        let mut ran = entry("allowed");
        assert_eq!(result(&ran), (Kind::Unknown, "Result unavailable".into()));
        ran.ended = Some("exited".into());
        ran.exit_code = Some(0);
        assert_eq!(result(&ran), (Kind::Succeeded, "Succeeded".into()));
        ran.exit_code = Some(3);
        assert_eq!(result(&ran), (Kind::Failed, "Failed · exit 3".into()));
        assert_eq!(
            result_sentence(&ran, Kind::Failed, "Failed · exit 3"),
            "Ran and exited with code 3."
        );
        ran.stop = Some(McpStop {
            kind: McpStopKind::Refused,
            window: Some(McpWindow::ServerKey),
            reason: None,
        });
        assert_eq!(result(&ran), (Kind::NotRun, "Refused by you".into()));
        assert_eq!(
            result_sentence(&ran, Kind::NotRun, "Refused by you"),
            "Refused by you in the server key window."
        );
        assert_eq!(result(&entry("tunnel_started")).0, Kind::Succeeded);
        assert_eq!(result(&entry("database_not_started")).0, Kind::NotRun);
        assert_eq!(result(&entry("tunnel_starting")).1, "Still connecting");
        assert_eq!(result(&entry("database_write_uncertain")).0, Kind::Unknown);
        assert_eq!(result(&entry("denied")).1, "Denied");
    }

    #[test]
    fn a_title_names_the_action_and_its_host_by_what_became_of_it() {
        let ran = entry("allowed");
        assert_eq!(
            title(&ran, Kind::Succeeded),
            ("Ran a command on ".into(), "web-1".into())
        );
        assert_eq!(title(&ran, Kind::NotRun).0, "Asked to run a command on ");
        let mut tunnel = entry("tunnel_started");
        tunnel.tunnel = Some("Database".into());
        assert_eq!(
            title(&tunnel, Kind::Succeeded).0,
            "Started tunnel Database through "
        );
        let mut query = entry("database_queried");
        query.database = Some("Orders".into());
        query.alias.clear();
        assert_eq!(
            title(&query, Kind::Succeeded),
            ("Queried database Orders".into(), String::new())
        );
        assert_eq!(
            title(&entry("host_creation_not_completed"), Kind::NotRun).0,
            "Proposed a new host "
        );
        assert_eq!(observed_client(&ran), "An unidentified AI client");
    }

    #[test]
    fn filters_narrow_by_result_action_and_text() {
        assert_eq!(action(&entry("scp_uploaded")), Action::Transfer);
        assert_eq!(action(&entry("host_key_verified")), Action::ServerKey);
        assert_eq!(action(&entry("transport_set")), Action::Change);
        assert_eq!(action(&entry("host_updated")), Action::Change);
        assert_eq!(action(&entry("database_queried")), Action::Database);
        assert_eq!(action(&entry("allowed")), Action::Command);
        let saved = entry("tunnel_started");
        assert!(matches(&saved, "", &Filters::default(), false));
        assert!(matches(
            &saved,
            " WEB ",
            &only(Some(Kind::Succeeded), Some(Action::Tunnel)),
            false
        ));
        assert!(!matches(&saved, "", &only(Some(Kind::Failed), None), false));
        assert!(matches(&saved, "", &only(Some(Kind::Failed), None), true));
        assert!(!matches(
            &saved,
            "",
            &only(None, Some(Action::Command)),
            false
        ));
        assert!(!matches(&saved, "database", &Filters::default(), false));
        assert!(matches(
            &saved,
            "started tunnel",
            &Filters::default(),
            false
        ));
        let client = Filters {
            client: Some("An unidentified AI client".into()),
            host: Some("alias:web-1".into()),
            ..Default::default()
        };
        assert!(matches(&saved, "", &client, false));
    }
}
