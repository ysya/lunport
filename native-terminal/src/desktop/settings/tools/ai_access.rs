//! This device's AI access, laid out as the web interface's AI access settings: whether local AI tools may use Lunport, the hosts,
//! Groups and databases they may reach, how their requests are reviewed, how a tool is connected, and the latest AI activity.
use super::Settings;
use super::activity::{entry_time, result, shown, title};
use crate::ui;
use gpui::{
    AnyElement, App, ClickEvent, ClipboardItem, Context, Div, ElementId, Entity, FontWeight, Hsla,
    SharedString, Subscription, Window, div, prelude::*, relative, rems,
};
use gpui_component::{
    ActiveTheme, Disableable, IndexPath, Sizable,
    button::ButtonVariants,
    checkbox::Checkbox,
    input::{Input, InputEvent, InputState},
    select::{Select, SelectEvent, SelectState},
    switch::Switch,
};
use lunport_service::desktop_core::{
    DatabaseSummary, DesktopCore,
    activity::recorded_time,
    ai::{
        self, AccessRows, ApprovalMode, ClientAdded, McpStatus, SetupClient, SetupFormat,
        SetupOverview,
    },
};
use lunport_service::identity_migration::{self as migration, mcp_configs::McpNotice};
use std::{collections::HashMap, sync::Arc, time::Duration};

/// How often an open page reads the status again.
const REFRESH: Duration = Duration::from_secs(2);
/// The AI tools Lunport can add itself to, and the one it cannot ("Other agent", `None`), with what each card says of it.
const CLIENTS: [(Option<SetupClient>, &str, &str); 6] = [
    (
        Some(SetupClient::Codex),
        "Codex",
        "Desktop, CLI and IDE extension",
    ),
    (
        Some(SetupClient::ClaudeCode),
        "Claude Code",
        "Available across your projects",
    ),
    (
        Some(SetupClient::ClaudeDesktop),
        "Claude Desktop",
        "Claude app on this computer",
    ),
    (
        Some(SetupClient::Cursor),
        "Cursor",
        "Review and add in Cursor",
    ),
    (
        Some(SetupClient::Vscode),
        "VS Code",
        "Copilot and compatible agents",
    ),
    (None, "Other agent", "Use a local MCP server"),
];
const FORMATS: [(SetupFormat, &str); 3] = [
    (SetupFormat::Json, "JSON · Most agents"),
    (SetupFormat::Toml, "TOML · Codex"),
    (SetupFormat::Vscode, "JSON · VS Code"),
];
const ACCESS: [&str; 3] = ["All access", "Allowed", "Not allowed"];

/// What a PostgreSQL connection's row says about its password, whether or not AI tools may run SQL on it.
const NO_PASSWORD: &str =
    "SQL runs over Lunport's own connection to the server; no password is shared.";
/// What a read-only query on a PostgreSQL connection promises, said once AI tools may run SQL on it.
const READ_ONLY: &str = "Read queries run in read-only transactions. That stops a statement's own writes, but not everything a statement can do, so use a database user that can only read.";

fn next_step(client: Option<SetupClient>) -> &'static str {
    match client {
        Some(SetupClient::Codex) => {
            "Start a new chat in Codex to load Lunport. The desktop app, CLI and IDE extension share this setup."
        }
        Some(SetupClient::ClaudeCode) => {
            "Start a new Claude Code session to load Lunport across your projects."
        }
        Some(SetupClient::ClaudeDesktop) => "Quit and reopen Claude Desktop to load Lunport.",
        Some(SetupClient::Cursor) => {
            "Review the installation in Cursor, then enable Lunport in your agent’s tools."
        }
        Some(SetupClient::Vscode) => {
            "Review the installation in VS Code and confirm that you trust Lunport when asked."
        }
        None => "Choose a local MCP server in your agent and use the command and arguments below.",
    }
}

fn state_label(state: &str) -> &'static str {
    match state {
        "configured" => "Configured",
        "needs_repair" => "Needs repair",
        "disabled" => "Disabled",
        "unavailable" => "Manual setup",
        "external" => "Open in app",
        _ => "Not added",
    }
}

fn add_label(state: &str, client: SetupClient) -> String {
    match state {
        "configured" => "Configured".into(),
        "disabled" => "Enable in this tool".into(),
        "needs_repair" => "Repair setup".into(),
        _ => format!("Add to {}", client.name()),
    }
}

/// The command that adds Lunport to Codex or Claude Code from a terminal, quoted for this computer's shell.
fn terminal_setup(executable: &str, client: SetupClient) -> Option<String> {
    let command = match client {
        SetupClient::Codex => "codex mcp add",
        SetupClient::ClaudeCode => "claude mcp add --scope user --transport stdio",
        _ => return None,
    };
    let quoted = if cfg!(windows) {
        format!("'{}'", executable.replace('\'', "''"))
    } else {
        format!("'{}'", executable.replace('\'', "'\\''"))
    };
    Some(format!("{command} lunport -- {quoted} --mcp"))
}

/// A part of the AI access settings.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Resources,
    Approvals,
    Clients,
}

/// What the resource access card lists.
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Groups,
    Hosts,
    Databases,
}

/// A Group as the library holds it: its place in the tree and whether it is synced.
#[derive(Clone, Default)]
struct GroupPlace {
    name: String,
    parent: Option<String>,
    synced: bool,
}

/// A host as the access list describes it: where it connects and the Group it is in.
#[derive(Clone, Default)]
struct HostPlace {
    address: String,
    group: Option<String>,
}

/// A database as the access list describes it.
#[derive(Clone, Default)]
struct DatabasePlace {
    target: String,
    route: String,
    kind: String,
    /// Whether Lunport can run SQL on it, which a Direct SQL grant needs.
    sql: bool,
    /// The library host it is reached through, which an AI client must be allowed as well.
    route_host: Option<String>,
}

impl DatabasePlace {
    fn of(database: &DatabaseSummary) -> Self {
        Self {
            target: database.target.clone(),
            route: database.route.clone(),
            kind: database.kind.clone(),
            sql: database.supports_console,
            route_host: None,
        }
    }

    /// Whether the Databases list offers a Direct SQL grant for it.
    fn grants_sql(&self) -> bool {
        self.sql
    }
}

/// What the library says of the hosts, Groups and databases the grants name.
#[derive(Clone, Default)]
struct Library {
    groups: HashMap<String, GroupPlace>,
    hosts: HashMap<String, HostPlace>,
    databases: HashMap<String, DatabasePlace>,
}

impl Library {
    fn read(core: &Arc<DesktopCore>) -> Self {
        let Ok(snapshot) = core.snapshot() else {
            return Self::default();
        };
        let groups = snapshot
            .groups
            .entries
            .iter()
            .map(|view| {
                let group = &view.group;
                (
                    group.id.clone(),
                    GroupPlace {
                        name: group.payload.name.clone(),
                        parent: group.payload.parent_id.clone(),
                        synced: !matches!(group.scope, ai::HostScope::Local),
                    },
                )
            })
            .collect();
        let hosts = snapshot
            .hosts
            .iter()
            .map(|host| {
                let user = &host.draft.user;
                let address = format!(
                    "{}{}:{}",
                    if user.is_empty() {
                        String::new()
                    } else {
                        format!("{user}@")
                    },
                    host.effective_address,
                    host.effective_port
                );
                (
                    host.id.clone(),
                    HostPlace {
                        address,
                        group: host.group_id.clone(),
                    },
                )
            })
            .collect();
        let mut databases: HashMap<String, DatabasePlace> = snapshot
            .databases
            .iter()
            .map(|database| (database.id.clone(), DatabasePlace::of(database)))
            .collect();
        for view in core.sql().database_views().unwrap_or_default() {
            if let Some(place) = databases.get_mut(&view.database.id) {
                place.route_host = view.database.route_host().map(str::to_owned);
            }
        }
        Self {
            groups,
            hosts,
            databases,
        }
    }

    /// The Group with this id and the Groups above it, nearest first; a loop in the tree ends the chain.
    fn chain(&self, id: Option<&str>) -> Vec<String> {
        let mut chain: Vec<String> = vec![];
        let mut next = id.map(str::to_owned);
        while let Some(id) = next {
            if chain.contains(&id) {
                break;
            }
            next = self.groups.get(&id).and_then(|group| group.parent.clone());
            chain.push(id);
        }
        chain
    }

    /// A Group's place in the tree, its ancestors' names first.
    fn path(&self, id: &str, name: &str) -> String {
        let chain = self.chain(Some(id));
        let mut names: Vec<String> = chain
            .iter()
            .skip(1)
            .filter_map(|id| self.groups.get(id).map(|group| shown(&group.name)))
            .collect();
        names.reverse();
        names.push(shown(name));
        names.join(" / ")
    }
}

/// What the page reads from the owner on its timer.
struct Reading {
    status: Result<McpStatus, String>,
    rows: Option<AccessRows>,
    /// The library's places, read again only when the library moved on from the generation the page shows.
    library: Option<Library>,
    /// The status as text, or the error that took its place: two readings with the same mark show the same status.
    mark: String,
}

impl Reading {
    /// Reads the owner for a page that shows the library's places as of `generation`. This waits for the owner's locks, which a
    /// sync round can hold across a network call, so the timer takes it off the window's thread.
    fn take(core: &Arc<DesktopCore>, generation: Option<&str>) -> Self {
        let status = core.ai_status();
        let rows = status
            .as_ref()
            .ok()
            .and_then(|_| core.ai_access_rows().ok());
        let moved = rows.as_ref().map(|rows| rows.generation.as_str()) != generation;
        let library = (status.is_ok() && moved).then(|| Library::read(core));
        let mark = match &status {
            Ok(status) => format!("{status:?}"),
            Err(error) => error.clone(),
        };
        Self {
            status,
            rows,
            library,
            mark,
        }
    }

    /// Whether showing this reading changes a page that shows `mark` and `rows`.
    fn changes(&self, mark: Option<&str>, rows: &Option<AccessRows>) -> bool {
        self.library.is_some() || mark != Some(self.mark.as_str()) || *rows != self.rows
    }
}

pub(super) struct AiAccess {
    core: Arc<DesktopCore>,
    polling: bool,
    /// Counts the readings the page took itself, so one the timer began before a change does not replace what the change showed.
    revision: u64,
    /// The mark of the reading the page shows.
    mark: Option<String>,
    busy: bool,
    status: Option<McpStatus>,
    rows: Option<AccessRows>,
    library: Library,
    /// The library generation `library` was read at.
    library_generation: Option<String>,
    setup: Option<SetupOverview>,
    error: Option<String>,
    notice: Option<String>,
    /// The person is reading what Auto-log allows, and has ticked that they understand it or not.
    risk: Option<bool>,
    limit: Entity<InputState>,
    /// What saving the limit last answered, and whether it failed. It is shown under the limit, apart from the page's notices.
    limit_note: Option<(String, bool)>,
    limit_shown: Option<u32>,
    /// The chosen AI tool; `None` is any other agent, set up by hand.
    client: Option<SetupClient>,
    format: usize,
    manual: bool,
    tab: Tab,
    view: View,
    access: usize,
    search: Entity<InputState>,
    database_search: Entity<InputState>,
    formats: Entity<SelectState<Vec<&'static str>>>,
    filters: Entity<SelectState<Vec<&'static str>>>,
    /// What was copied last, for its button to say so.
    copied: Option<&'static str>,
    /// What the move to the new program did to the AI tools' MCP settings, until the person dismisses it.
    migration: Option<McpNotice>,
    /// What was failing in the notice when the person dismissed it in this window: only something else failing brings it back.
    migration_seen: Option<Vec<Option<SetupClient>>>,
    /// A preview's status and grants, which the core does not replace.
    fixed: bool,
    _subscriptions: Vec<Subscription>,
}

//// The notice of what the move to the new program did to the AI tools' MCP settings: the clients it updated, which need a
/// restart, what it could not update and why, and the setups it cannot reach, which are added again by hand.
pub(crate) fn migration_card(
    notice: &McpNotice,
    dismiss: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    open_settings: bool,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    let foreground = theme.foreground;
    let names: Vec<&str> = notice.updated.iter().map(|client| client.name()).collect();
    let unchecked: Vec<&str> = notice
        .failed
        .iter()
        .filter(|failed| failed.client.is_none())
        .map(|failed| failed.reason.as_str())
        .collect();
    let clients: Vec<(SetupClient, &str)> = notice
        .failed
        .iter()
        .filter_map(|failed| failed.client.map(|client| (client, failed.reason.as_str())))
        .collect();
    let title = if !clients.is_empty() {
        "Some AI tools still start the earlier program"
    } else if !unchecked.is_empty() {
        "Lunport could not check your AI tools"
    } else {
        "Add Lunport to Cursor and VS Code again"
    };
    let line = |text: String| div().child(text);
    let mut card = div()
        .relative()
        .flex()
        .flex_col()
        .gap(rems(0.375))
        .p(rems(1.))
        .border_1()
        .border_color(theme.border)
        .rounded(rems(0.5))
        .bg(theme.popover)
        .shadow_lg()
        .text_size(rems(0.75))
        .line_height(relative(1.5))
        .text_color(theme.muted_foreground)
        .child(
            div()
                .absolute()
                .top(rems(0.5))
                .right(rems(0.5))
                .child(
                    ui::icon_button("ai-migration-dismiss", "close", "Dismiss")
                        .on_click(dismiss),
                ),
        )
        .child(
            div()
                .pr(rems(1.5))
                .text_size(rems(0.875))
                .font_weight(FontWeight::MEDIUM)
                .text_color(foreground)
                .child(title),
        );
    if !names.is_empty() {
        card = card.child(line(format!(
            "Lunport updated {} to start the new program. Restart {}: a session that is already running keeps the earlier program until it restarts.",
            listed(&names),
            if names.len() == 1 { "it" } else { "them" }
        )));
    }
    for reason in unchecked {
        card = card.child(line(shown(reason)));
    }
    if !clients.is_empty() {
        card = card
            .child(line("Lunport could not update these:".into()))
            .child(div().pl(rems(1.)).flex().flex_col().gap(rems(0.25)).children(
                clients.into_iter().map(|(client, reason)| {
                    div()
                        .child(
                            div()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(foreground)
                                .child(format!("• {}:", client.name())),
                        )
                        .child(shown(reason))
                        .flex()
                        .flex_wrap()
                        .gap(rems(0.25))
                }),
            ));
    }
    if !notice.failed.is_empty() {
        card = card.child(line("Lunport checks them again the next time it starts.".into()));
    }
    card.child(line("Cursor and VS Code keep the setup they installed from a link, which still starts the earlier program. In Settings → AI access, choose Cursor or VS Code and add Lunport again.".into()))
        .child(line("Export or copy MCP configurations you made earlier again, too.".into()))
        .when(open_settings, |card| {
            card.child(div().pt(rems(0.25)).child(
                ui::small_button("migration-ai-access", None, "Open AI access")
                    .outline()
                    .on_click(|_, _, cx| crate::settings::open_ai_access(cx)),
            ))
        })
}


// Names in a sentence: "A", "A and B", "A, B and C".
fn listed(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Whether the MCP settings notice is shown, given what was failing when it was dismissed in this window (`None`: not dismissed
/// here): only something that newly fails brings it back.
fn shows_notice(notice: Option<&McpNotice>, seen: Option<&[Option<SetupClient>]>) -> bool {
    notice.is_some_and(|notice| {
        seen.is_none_or(|seen| notice.failed.iter().any(|failed| !seen.contains(&failed.client)))
    })
}

impl AiAccess {
    /// The page, when this desktop owns a library.
    pub(super) fn new_entity<T>(window: &mut Window, cx: &mut Context<T>) -> Option<Entity<Self>> {
        let core = cx.global::<Settings>().owner.clone()?;
        #[cfg(debug_assertions)]
        if let Some(state) = preview::state() {
            return Some(cx.new(|cx| {
                let mut page = Self::blank(core, window, cx);
                preview::apply(&mut page, &state, window, cx);
                page
            }));
        }
        Some(cx.new(|cx| Self::new(core, window, cx)))
    }

    fn new(core: Arc<DesktopCore>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut page = Self::blank(core, window, cx);
        page.reload(window, cx);
        page.inspect_clients(cx);
        if page
            .rows
            .as_ref()
            .is_some_and(|rows| rows.groups.is_empty())
        {
            page.show(View::Hosts, window, cx);
        }
        page
    }

    /// The page before it has read anything.
    fn blank(core: Arc<DesktopCore>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search =
            cx.new(|cx| InputState::new(window, cx).placeholder("Search Groups or member hosts…"));
        let database_search =
            cx.new(|cx| InputState::new(window, cx).placeholder("Search databases…"));
        let formats = cx.new(|cx| {
            SelectState::new(
                FORMATS.map(|(_, label)| label).to_vec(),
                Some(IndexPath::new(0)),
                window,
                cx,
            )
        });
        let filters =
            cx.new(|cx| SelectState::new(ACCESS.to_vec(), Some(IndexPath::new(0)), window, cx));
        let changed =
            |this: &mut Self, _: Entity<InputState>, event: &InputEvent, cx: &mut Context<Self>| {
                if matches!(event, InputEvent::Change) {
                    let _ = this;
                    cx.notify();
                }
            };
        let subscriptions = vec![
            cx.subscribe(&search, changed),
            cx.subscribe(&database_search, changed),
            cx.subscribe(
                &formats,
                |this, _, event: &SelectEvent<Vec<&'static str>>, cx| {
                    let SelectEvent::Confirm(Some(label)) = event else {
                        return;
                    };
                    this.format = FORMATS
                        .iter()
                        .position(|(_, known)| known == label)
                        .unwrap_or(0);
                    this.copied = None;
                    cx.notify();
                },
            ),
            cx.subscribe(
                &filters,
                |this, _, event: &SelectEvent<Vec<&'static str>>, cx| {
                    let SelectEvent::Confirm(Some(label)) = event else {
                        return;
                    };
                    this.access = ACCESS.iter().position(|known| known == label).unwrap_or(0);
                    cx.notify();
                },
            ),
        ];
        Self {
            core,
            polling: false,
            revision: 0,
            mark: None,
            busy: false,
            status: None,
            rows: None,
            library: Library::default(),
            library_generation: None,
            setup: None,
            error: None,
            notice: None,
            risk: None,
            limit: cx.new(|cx| InputState::new(window, cx).placeholder("MiB")),
            limit_note: None,
            limit_shown: None,
            client: Some(SetupClient::Codex),
            format: 0,
            manual: false,
            tab: Tab::Resources,
            view: View::Groups,
            access: 0,
            search,
            database_search,
            formats,
            filters,
            copied: None,
            migration: None,
            migration_seen: None,
            fixed: false,
            _subscriptions: subscriptions,
        }
    }

    /// Closes the MCP settings notice, here and for later starts. A dismissal that cannot be recorded still holds in this window.
    fn dismiss_migration(&mut self, cx: &mut Context<Self>) {
        let Some(notice) = &self.migration else {
            return;
        };
        let seen: Vec<Option<SetupClient>> =
            notice.failed.iter().map(|failed| failed.client).collect();
        self.migration_seen = Some(seen.clone());
        cx.notify();
        if self.fixed {
            return;
        }
        cx.background_executor()
            .spawn(async move {
                if let Err(error) = migration::dismiss_mcp_notice(&seen) {
                    eprintln!("The MCP settings notice's dismissal was not recorded: {error}");
                }
            })
            .detach();
    }

    /// Lists `view` in the resource access card, with the search that suits it.
    fn show(&mut self, view: View, window: &mut Window, cx: &mut Context<Self>) {
        self.view = view;
        let placeholder = if view == View::Groups {
            "Search Groups or member hosts…"
        } else {
            "Search hosts, destinations or Groups…"
        };
        self.search.update(cx, |input, cx| {
            input.set_placeholder(placeholder, window, cx)
        });
        cx.notify();
    }

    /// The configuration a client is given by hand, in `format`.
    fn configuration(&self, format: SetupFormat) -> Result<String, String> {
        #[cfg(debug_assertions)]
        if self.fixed {
            return Ok(preview::configuration(format));
        }
        ai::client_configuration(format).map(|(_, text)| text)
    }

    /// The page after the changes a person makes on it: access on, the first host allowed, a limit typed and saved, and the Auto-log
    /// review open over the Clients tab with its manual setup shown.
    pub(super) fn smoke(
        core: Arc<DesktopCore>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut page = Self::new(core, window, cx);
        page.polling = true;
        page.change(|core| core.set_ai_enabled(true), window, cx);
        let host = page.rows.as_ref().unwrap().hosts[0].id.clone();
        page.change(
            move |core| core.set_ai_host_allowed(&host, true),
            window,
            cx,
        );
        page.limit
            .update(cx, |input, cx| input.set_value("64", window, cx));
        page.save_limit(window, cx);
        assert!(page.error.is_none(), "{:?}", page.error);
        assert_eq!(page.limit_note, Some(("Transfer limit saved: 64 MiB.".into(), false)));
        // Auto-log is refused until its risk is acknowledged.
        page.change(
            |core| core.set_ai_approval_mode(ApprovalMode::AutoLog, false),
            window,
            cx,
        );
        assert!(page.error.take().is_some());
        page.risk = Some(false);
        page.tab = Tab::Clients;
        page.manual = true;
        page
    }

    fn reload(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.fixed {
            return;
        }
        self.revision += 1;
        let reading = Reading::take(&self.core, self.library_generation.as_deref());
        self.read(reading, window, cx);
    }

    /// Shows a reading of the owner.
    fn read(&mut self, reading: Reading, window: &mut Window, cx: &mut Context<Self>) {
        self.mark = Some(reading.mark);
        match reading.status {
            Ok(status) => {
                // The field follows the saved limit until the person types another.
                if self.limit_shown != Some(status.max_transfer_mib) {
                    self.limit_shown = Some(status.max_transfer_mib);
                    let text = status.max_transfer_mib.to_string();
                    self.limit
                        .update(cx, |input, cx| input.set_value(text, window, cx));
                }
                self.status = Some(status);
                // The library's places were read again only when the library moved on.
                if let Some(library) = reading.library {
                    self.library = library;
                    self.library_generation =
                        reading.rows.as_ref().map(|rows| rows.generation.clone());
                }
                self.rows = reading.rows;
            }
            Err(error) => {
                self.status = None;
                self.rows = None;
                self.error = Some(error);
            }
        }
        cx.notify();
    }

    fn inspect_clients(&mut self, cx: &mut Context<Self>) {
        // A preview's clients are made up; this computer's are not read.
        if self.fixed {
            return;
        }
        let read = cx.background_executor().spawn(async { ai::client_setup() });
        cx.spawn(async move |view, cx| {
            let setup = read.await;
            let _ = view.update(cx, |this, cx| {
                match setup {
                    Ok(setup) => this.setup = Some(setup),
                    Err(error) => this.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Applies one change to the policy and shows the status it leaves.
    fn change(
        &mut self,
        change: impl FnOnce(&DesktopCore) -> Result<(), String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // A preview changes nothing that is saved.
        if self.fixed {
            return;
        }
        self.notice = None;
        self.error = change(&self.core).err();
        self.reload(window, cx);
        // A request the change withdrew leaves its window.
        cx.defer(crate::ai_request::sync);
    }

    /// A change to one grant, with the line that says what it did once it is done.
    fn grant(
        &mut self,
        change: impl FnOnce(&DesktopCore) -> Result<(), String>,
        done: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.change(change, window, cx);
        if self.error.is_none() && !self.fixed {
            self.notice = Some(done);
        }
    }

    fn save_limit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // A preview changes nothing that is saved.
        if self.fixed {
            return;
        }
        let text = self.limit.read(cx).value().to_string();
        self.limit_note = Some(match transfer_limit(&text) {
            None => ("Choose a transfer limit from 1 to 10240 MiB.".into(), true),
            Some(limit) => match self.core.set_ai_transfer_limit(limit) {
                Ok(()) => (format!("Transfer limit saved: {limit} MiB."), false),
                Err(error) => (error, true),
            },
        });
        self.reload(window, cx);
        // A transfer the new limit withdrew leaves its window.
        cx.defer(crate::ai_request::sync);
        cx.notify();
    }

    fn add_client(&mut self, cx: &mut Context<Self>) {
        let Some(client) = self.client else {
            return;
        };
        if self.busy || self.fixed {
            return;
        }
        self.busy = true;
        self.notice = None;
        self.error = None;
        let adding = cx
            .background_executor()
            .spawn(async move { ai::add_client(client) });
        cx.spawn(async move |view, cx| {
            let added = adding.await;
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                match added {
                    Ok(ClientAdded::OpenLink(link)) => {
                        cx.open_url(&link);
                        this.notice = Some(format!(
                            "Continue in {}. {}",
                            client.name(),
                            next_step(Some(client))
                        ));
                    }
                    Ok(ClientAdded::Saved(result)) => {
                        let backup = result
                            .backup_path
                            .map(|path| {
                                format!(" Original settings backed up to {}.", shown(&path))
                            })
                            .unwrap_or_default();
                        this.notice = Some(format!(
                            "{} setup saved. {}{backup}",
                            client.name(),
                            next_step(Some(client))
                        ));
                    }
                    Err(error) => this.error = Some(error),
                }
                this.inspect_clients(cx);
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn copy(&mut self, what: &'static str, text: String, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.copied = Some(what);
        cx.notify();
    }

    /// The line tabs that choose a part of the settings.
    fn tabs(&self, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (muted, foreground, border) = (theme.muted_foreground, theme.foreground, theme.border);
        let mut list = div()
            .flex()
            .items_end()
            .gap(rems(0.25))
            .border_b_1()
            .border_color(border);
        for (tab, label) in [
            (Tab::Resources, "Resources"),
            (Tab::Approvals, "Approvals"),
            (Tab::Clients, "Clients"),
        ] {
            let chosen = self.tab == tab;
            list = list.child(
                div()
                    .id(SharedString::from(format!("ai-tab-{label}")))
                    .h(rems(2.))
                    .px(rems(0.75))
                    .flex()
                    .items_center()
                    .border_b_2()
                    .border_color(if chosen {
                        foreground
                    } else {
                        gpui::transparent_black()
                    })
                    .cursor_pointer()
                    .text_size(rems(0.875))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(if chosen { foreground } else { muted })
                    .group(ui::HOVER)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.tab = tab;
                        cx.notify();
                    }))
                    .child(ui::hover_tint((!chosen).then_some(foreground), move || label)),
            );
        }
        list
    }

    fn resources(&self, cx: &mut Context<Self>) -> Div {
        let section = settings_section(
            "Resource access",
            "Group access includes subgroups and future members.",
            true,
            cx,
        );
        let Some(rows) = &self.rows else {
            return section.child(hint("The connection library is unavailable.", cx));
        };
        let theme = cx.theme();
        let (muted, border, primary) = (theme.muted_foreground, theme.border, theme.primary);
        let card_ground = ui::mix(theme.group_box, gpui::transparent_black(), 0.3);
        let header_ground = ui::mix(theme.muted, gpui::transparent_black(), 0.2);
        let footer_ground = ui::mix(theme.muted, gpui::transparent_black(), 0.1);
        let status = self.status.as_ref();
        let allowed_hosts = rows
            .hosts
            .iter()
            .filter(|host| host.allowed || host.inherited)
            .count();
        let mut card = div()
            .flex()
            .flex_col()
            .overflow_hidden()
            .border_1()
            .border_color(border)
            .rounded(rems(0.7))
            .bg(card_ground);
        if self.view != View::Databases {
            card = card.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(rems(0.75))
                    .px(rems(1.))
                    .py(rems(0.75))
                    .border_b_1()
                    .border_color(border)
                    .bg(header_ground)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(rems(0.625))
                            .child(
                                ui::icon("shield-check")
                                    .size(rems(1.25))
                                    .text_color(primary),
                            )
                            .child(
                                div()
                                    .text_size(rems(0.875))
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(match status {
                                        None => "Permissions unavailable".to_owned(),
                                        Some(_) => format!(
                                            "{allowed_hosts} of {} hosts allowed",
                                            rows.hosts.len()
                                        ),
                                    }),
                            ),
                    )
                    .child(div().text_size(rems(0.75)).text_color(muted).child(
                        if status.is_some_and(|status| !status.enabled) {
                            "AI access is off · Rules are saved"
                        } else {
                            "On this device"
                        },
                    )),
            );
        }
        let mut views = vec![(View::Groups, "folder", "Groups", Some(rows.groups.len()))];
        views.push((View::Hosts, "server", "Hosts", Some(rows.hosts.len())));
        views.push((View::Databases, "database", "Databases", None));
        let mut pills = div()
            .h(rems(2.))
            .p(gpui::px(3.))
            .flex()
            .items_center()
            .rounded(rems(0.5))
            .bg(theme.muted);
        for (view, icon, label, count) in views {
            let chosen = self.view == view;
            let (foreground, background) = (theme.foreground, theme.background);
            pills = pills.child(
                div()
                    .id(SharedString::from(format!("ai-view-{label}")))
                    .h(rems(1.75))
                    .px(rems(0.75))
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .rounded(rems(0.4))
                    .cursor_pointer()
                    .text_size(rems(0.875))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(if chosen { foreground } else { muted })
                    .when(chosen, |pill| pill.bg(background).shadow_sm())
                    .on_click(cx.listener(move |this, _, window, cx| this.show(view, window, cx)))
                    .child(ui::icon(icon).size(rems(0.875)))
                    .child(label)
                    .children(count.map(|count| {
                        div()
                            .text_size(rems(0.75))
                            .text_color(ui::mix(foreground, gpui::transparent_black(), 0.6))
                            .child(count.to_string())
                    })),
            );
        }
        card = card.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(rems(0.75))
                .px(rems(1.))
                .pt(rems(0.75))
                .child(pills)
                .when(self.view != View::Databases, |row| {
                    row.child(
                        div().w(rems(9.)).child(
                            Select::new(&self.filters)
                                .w_full()
                                .h(rems(2.))
                                .text_size(rems(0.875)),
                        ),
                    )
                }),
        );
        card = match self.view {
            View::Databases => card.child(self.databases(rows, cx)),
            view => {
                let search = div().px(rems(1.)).py(rems(0.75)).child(
                    Input::new(&self.search)
                        .h(rems(2.25))
                        .text_size(rems(0.875))
                        .prefix(ui::icon("search").size(rems(0.875)).text_color(muted)),
                );
                let list = if view == View::Groups {
                    self.group_list(rows, cx)
                } else {
                    self.host_list(rows, cx)
                };
                let theme = cx.theme();
                card.child(search)
                    .child(list.border_t_1().border_color(theme.border))
                    .child(
                        div()
                            .px(rems(1.))
                            .py(rems(0.625))
                            .border_t_1()
                            .border_color(theme.border)
                            .bg(footer_ground)
                            .text_size(rems(0.75))
                            .text_color(theme.muted_foreground)
                            .child(if view == View::Groups {
                                "Group grants apply to current and future members, including synced hosts."
                            } else {
                                "Removing a direct grant keeps any access provided by a Group."
                            }),
                    )
            }
        };
        let theme = cx.theme();
        let (success, danger) = (theme.success, theme.danger);
        section
            .child(card)
            .children(self.notice.clone().map(|notice| {
                div()
                    .mt(rems(0.5))
                    .flex()
                    .items_start()
                    .gap(rems(0.375))
                    .text_size(rems(0.75))
                    .text_color(success)
                    .child(
                        div()
                            .mt(rems(0.125))
                            .child(ui::icon("check").size(rems(0.875))),
                    )
                    .child(notice)
            }))
            .children(self.error.clone().map(|error| {
                div()
                    .mt(rems(0.5))
                    .text_size(rems(0.75))
                    .text_color(danger)
                    .child(shown(&error))
            }))
    }

    /// Whether a row passes the access filter.
    fn passes(&self, allowed: bool) -> bool {
        match self.access {
            1 => allowed,
            2 => !allowed,
            _ => true,
        }
    }

    fn group_list(&self, rows: &AccessRows, cx: &mut Context<Self>) -> Div {
        let unknown = self.status.is_none();
        let needle = self.search.read(cx).value().trim().to_lowercase();
        if rows.groups.is_empty() {
            return div()
                .px(rems(1.))
                .py(rems(1.5))
                .flex()
                .flex_col()
                .items_center()
                .gap(rems(0.75))
                .child(
                    hint("No Groups yet. Allow individual hosts instead.", cx)
                        .text_size(rems(0.875)),
                )
                .child(
                    ui::small_button("ai-choose-hosts", None, "Choose hosts")
                        .outline()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.view = View::Hosts;
                            cx.notify();
                        })),
                );
        }
        let library = &self.library;
        let granted: HashMap<&str, bool> = rows
            .groups
            .iter()
            .map(|group| (group.id.as_str(), group.allowed))
            .collect();
        let source = |chain: &[String]| {
            chain
                .iter()
                .find(|id| granted.get(id.as_str()).copied().unwrap_or(false))
                .map(|id| {
                    library
                        .groups
                        .get(id)
                        .map_or_else(|| "a Group".to_owned(), |group| shown(&group.name))
                })
        };
        // Each host's Groups, its own and those above it.
        let host_chains: Vec<(bool, Vec<String>)> = rows
            .hosts
            .iter()
            .map(|host| {
                let group = library
                    .hosts
                    .get(&host.id)
                    .and_then(|place| place.group.clone());
                (
                    host.allowed || host.inherited,
                    library.chain(group.as_deref()),
                )
            })
            .collect();
        // The Groups in their tree's order: each under its parent, the roots in the library's order.
        let mut ordered: Vec<(usize, &ai::GroupAccessRow)> = vec![];
        let mut visit = vec![];
        for group in rows.groups.iter().rev() {
            let parent = library
                .groups
                .get(&group.id)
                .and_then(|place| place.parent.clone());
            if parent
                .as_ref()
                .is_none_or(|parent| !granted.contains_key(parent.as_str()))
            {
                visit.push((0usize, group));
            }
        }
        while let Some((depth, group)) = visit.pop() {
            if ordered.iter().any(|(_, seen)| seen.id == group.id) {
                continue;
            }
            ordered.push((depth, group));
            for child in rows.groups.iter().rev() {
                if library
                    .groups
                    .get(&child.id)
                    .and_then(|place| place.parent.as_deref())
                    == Some(group.id.as_str())
                {
                    visit.push((depth + 1, child));
                }
            }
        }
        let theme = cx.theme();
        let (muted, primary, border) = (theme.muted_foreground, theme.primary, theme.border);
        let mut list = div().flex().flex_col();
        let mut shown_rows = 0;
        for (index, (depth, group)) in ordered.into_iter().enumerate() {
            let chain = library.chain(Some(&group.id));
            let inherited = source(&chain[1.min(chain.len())..]);
            let allowed = group.allowed || inherited.is_some();
            let members: Vec<bool> = host_chains
                .iter()
                .filter(|(_, chain)| chain.contains(&group.id))
                .map(|(allowed, _)| *allowed)
                .collect();
            let member_allowed = members.iter().filter(|allowed| **allowed).count();
            let partial = !allowed && member_allowed > 0;
            let path = library.path(&group.id, &group.name);
            if !self.passes(allowed || member_allowed > 0) || !path.to_lowercase().contains(&needle)
            {
                continue;
            }
            shown_rows += 1;
            let count = members.len();
            let grant = match (group.allowed, &inherited) {
                (true, Some(source)) => format!("Direct grant + via {source}"),
                (true, None) => "Direct Group grant".to_owned(),
                (false, Some(source)) => format!("Via {source}"),
                (false, None) if partial => "Individual or subgroup grants".to_owned(),
                (false, None) => "Includes subgroups".to_owned(),
            };
            let synced = library
                .groups
                .get(&group.id)
                .is_some_and(|place| place.synced);
            let (row, generation, own) = (group.clone(), rows.generation.clone(), group.allowed);
            let name = shown(&group.name);
            let action = if own {
                ui::small_button(
                    ElementId::NamedInteger("ai-group-remove".into(), index as u64),
                    None,
                    "Remove grant",
                )
                .ghost()
            } else if inherited.is_some() {
                ui::small_button(
                    ElementId::NamedInteger("ai-group-separately".into(), index as u64),
                    None,
                    "Allow separately",
                )
                .ghost()
            } else {
                ui::small_button(
                    ElementId::NamedInteger("ai-group-allow".into(), index as u64),
                    None,
                    "Allow Group",
                )
                .outline()
            }
            .disabled(unknown)
            .on_click(cx.listener(move |this, _, window, cx| {
                let (row, generation) = (row.clone(), generation.clone());
                let done = if own {
                    format!("Removed the direct grant for {name}. Other grants still apply.")
                } else {
                    format!("Allowed {name}, including its subgroups.")
                };
                this.grant(
                    move |core| core.set_ai_group_allowed(&row, &generation, !own),
                    done,
                    window,
                    cx,
                );
            }));
            list = list.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_x(rems(0.75))
                    .gap_y(rems(0.5))
                    .pl(rems(1. + depth.min(4) as f32 * 1.0667))
                    .pr(rems(1.))
                    .py(rems(0.75))
                    .when(shown_rows > 1, |row| row.border_t_1().border_color(border))
                    .child(ui::icon("folder").size(rems(1.)).text_color(if allowed {
                        primary
                    } else {
                        muted
                    }))
                    .child(
                        div()
                            .flex_1()
                            .min_w(rems(7.))
                            .child(
                                div()
                                    .text_size(rems(0.875))
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(shown(&group.name)),
                            )
                            .child(
                                div()
                                    .mt(rems(0.25))
                                    .flex()
                                    .flex_wrap()
                                    .gap_x(rems(0.375))
                                    .text_size(rems(0.75))
                                    .text_color(muted)
                                    .child(format!(
                                        "{}{count} {}",
                                        if partial && !unknown {
                                            format!("{member_allowed} of ")
                                        } else {
                                            String::new()
                                        },
                                        if count == 1 { "host" } else { "hosts" }
                                    ))
                                    .child("·")
                                    .child(if synced { "Synced" } else { "Local" })
                                    .child("·")
                                    .child(grant),
                            ),
                    )
                    .child(
                        div()
                            .ml_auto()
                            .flex()
                            .items_center()
                            .gap(rems(0.5))
                            .child(access_badge(self.status.as_ref().map(|status| status.enabled), allowed, partial, cx))
                            .child(action),
                    ),
            );
        }
        if shown_rows == 0 {
            return empty_line("No Groups match this search and filter.", cx);
        }
        list
    }

    fn host_list(&self, rows: &AccessRows, cx: &mut Context<Self>) -> Div {
        let unknown = self.status.is_none();
        if rows.hosts.is_empty() {
            return empty_line("No SSH hosts in this library.", cx);
        }
        let needle = self.search.read(cx).value().trim().to_lowercase();
        let library = &self.library;
        let granted: HashMap<&str, bool> = rows
            .groups
            .iter()
            .map(|group| (group.id.as_str(), group.allowed))
            .collect();
        let theme = cx.theme();
        let (muted, border) = (theme.muted_foreground, theme.border);
        let mono = ui::mono(cx);
        let mut list = div().flex().flex_col();
        let mut shown_rows = 0;
        for (index, host) in rows.hosts.iter().enumerate() {
            let place = library.hosts.get(&host.id).cloned().unwrap_or_default();
            let chain = library.chain(place.group.as_deref());
            let source = chain
                .iter()
                .find(|id| granted.get(id.as_str()).copied().unwrap_or(false))
                .map(|id| {
                    library
                        .groups
                        .get(id)
                        .map_or_else(|| "a Group".to_owned(), |group| shown(&group.name))
                });
            let group_path = place.group.as_deref().and_then(|id| {
                library
                    .groups
                    .get(id)
                    .map(|group| library.path(id, &group.name))
            });
            let allowed = host.allowed || host.inherited;
            let text = format!(
                "{} {} {} {}",
                host.name,
                place.address,
                host.id,
                group_path.as_deref().unwrap_or("")
            )
            .to_lowercase();
            if !self.passes(allowed) || !text.contains(&needle) {
                continue;
            }
            shown_rows += 1;
            let grant = match (host.allowed, &source) {
                (true, Some(source)) => format!("Individual grant + via {source}"),
                (true, None) => "Individual grant".to_owned(),
                (false, Some(source)) => format!("Via {source}"),
                (false, None) => group_path.clone().unwrap_or_else(|| "Ungrouped".into()),
            };
            let (id, own, name) = (host.id.clone(), host.allowed, shown(&host.name));
            let action = if own {
                ui::small_button(
                    ElementId::NamedInteger("ai-host-remove".into(), index as u64),
                    None,
                    "Remove direct grant",
                )
                .ghost()
            } else if host.inherited {
                ui::small_button(
                    ElementId::NamedInteger("ai-host-separately".into(), index as u64),
                    None,
                    "Allow separately",
                )
                .ghost()
            } else {
                ui::small_button(
                    ElementId::NamedInteger("ai-host-allow".into(), index as u64),
                    None,
                    "Allow host",
                )
                .outline()
            }
            .disabled(unknown)
            .on_click(cx.listener(move |this, _, window, cx| {
                let id = id.clone();
                let done = if own {
                    format!("Removed the individual grant for {name}. Other grants still apply.")
                } else {
                    format!("Allowed {name}.")
                };
                this.grant(
                    move |core| core.set_ai_host_allowed(&id, !own),
                    done,
                    window,
                    cx,
                );
            }));
            list = list.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_x(rems(0.75))
                    .gap_y(rems(0.5))
                    .px(rems(1.))
                    .py(rems(0.75))
                    .when(shown_rows > 1, |row| row.border_t_1().border_color(border))
                    .child(ui::icon("server").size(rems(1.)).text_color(muted))
                    .child(
                        div()
                            .flex_1()
                            .min_w(rems(7.))
                            .child(
                                div()
                                    .text_size(rems(0.875))
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(shown(&host.name)),
                            )
                            .when(!place.address.is_empty(), |column| {
                                column.child(
                                    div()
                                        .mt(rems(0.125))
                                        .font_family(mono.clone())
                                        .text_size(rems(0.75))
                                        .text_color(muted)
                                        .child(shown(&place.address)),
                                )
                            })
                            .child(
                                div()
                                    .mt(rems(0.25))
                                    .text_size(rems(0.75))
                                    .text_color(muted)
                                    .child(grant),
                            ),
                    )
                    .child(
                        div()
                            .ml_auto()
                            .flex()
                            .items_center()
                            .gap(rems(0.5))
                            .child(access_badge(self.status.as_ref().map(|status| status.enabled), allowed, false, cx))
                            .child(action),
                    ),
            );
        }
        if shown_rows == 0 {
            return empty_line("No hosts match this search and filter.", cx);
        }
        list
    }

    fn databases(&self, rows: &AccessRows, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (muted, border) = (theme.muted_foreground, theme.border);
        let needle = self.database_search.read(cx).value().trim().to_lowercase();
        let status = self.status.as_ref();
        let mut visible: Vec<_> = rows
            .databases
            .iter()
            // A database the library no longer describes stays listed, so that its grant can still be removed.
            .filter(|row| {
                self.library
                    .databases
                    .get(&row.id)
                    .is_none_or(DatabasePlace::grants_sql)
            })
            .map(|row| {
                (
                    row,
                    self.library
                        .databases
                        .get(&row.id)
                        .cloned()
                        .unwrap_or_default(),
                )
            })
            .filter(|(row, place)| {
                format!("{} {}", row.name, place.target)
                    .to_lowercase()
                    .contains(&needle)
            })
            .collect();
        visible.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        let mut part = div().flex().flex_col().gap(rems(0.75)).child(
            div()
                .flex()
                .flex_col()
                .gap(rems(0.5))
                .px(rems(1.))
                .pt(rems(0.75))
                .child(hint(
                    "Direct SQL grants allow reads and requests for writes. Every write requires approval. Local port management follows the database route.",
                    cx,
                ))
                .child(Input::new(&self.database_search).h(rems(2.)).text_size(rems(0.875))),
        );
        if visible.is_empty() {
            return part.child(
                div()
                    .px(rems(1.))
                    .pb(rems(0.75))
                    .text_size(rems(0.875))
                    .text_color(muted)
                    .child(if needle.is_empty() {
                        "No saved databases."
                    } else {
                        "No databases match this search."
                    }),
            );
        }
        let mut list = div().flex().flex_col().border_t_1().border_color(border);
        for (index, (row, place)) in visible.into_iter().enumerate() {
            let granted = row.allowed;
            let route = route_access(place.route_host.as_deref(), &rows.hosts);
            let sql = sql_status(status.map(|status| status.enabled), granted, route);
            // The route's line says what the grant still needs, as the database's details do.
            let route_line = match route {
                RouteAccess::Refused if granted => format!("{} · Host access required", shown(&place.route)),
                _ => shown(&place.route),
            };
            let postgres = place.kind == "PostgreSQL";
            let id = row.id.clone();
            let small = |text: String| div().text_size(rems(0.75)).text_color(muted).child(text);
            list = list.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_start()
                    .justify_between()
                    .gap(rems(0.75))
                    .px(rems(1.))
                    .py(rems(0.75))
                    .when(index > 0, |row| row.border_t_1().border_color(border))
                    .child(
                        div()
                            .flex_1()
                            .min_w(rems(11.))
                            .flex()
                            .flex_col()
                            .gap(rems(0.375))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(rems(0.5))
                                    .text_size(rems(0.875))
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(ui::icon("database").size(rems(1.)).text_color(muted))
                                    .child(shown(&row.name)),
                            )
                            .when(!place.target.is_empty(), |column| {
                                column.child(
                                    div()
                                        .flex()
                                        .flex_wrap()
                                        .items_center()
                                        .gap(rems(0.5))
                                        .child(small(shown(&place.target)))
                                        .when(!place.kind.is_empty(), |line| {
                                            line.child(ui::badge(
                                                place.kind.clone(),
                                                ui::Tone::Outline,
                                                cx,
                                            ))
                                        }),
                                )
                            })
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .text_size(rems(0.75))
                                    .child(div().text_color(muted).child("Direct SQL"))
                                    .child(div().font_weight(FontWeight::MEDIUM).child(sql)),
                            )
                            .when(!place.route.is_empty(), |column| column.child(small(route_line)))
                            .when(postgres, |column| column.child(small(NO_PASSWORD.into())))
                            .when(postgres && granted, |column| {
                                column.child(small(READ_ONLY.into()))
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(rems(0.5))
                            .text_size(rems(0.75))
                            .child("Direct SQL grant")
                            .child(
                                Switch::new(ElementId::NamedInteger(
                                    "ai-database".into(),
                                    index as u64,
                                ))
                                .checked(granted)
                                .disabled(status.is_none())
                                .on_click(cx.listener(
                                    move |this, allowed: &bool, window, cx| {
                                        let (id, allowed) = (id.clone(), *allowed);
                                        this.change(
                                            move |core| core.set_ai_database_allowed(&id, allowed),
                                            window,
                                            cx,
                                        );
                                    },
                                )),
                            ),
                    ),
            );
        }
        part = part.child(list);
        part
    }

    fn approvals(&self, status: Option<&McpStatus>, cx: &mut Context<Self>) -> Div {
        let auto = status.is_some_and(|status| status.approval_mode == ApprovalMode::AutoLog);
        let unknown = status.is_none();
        let theme = cx.theme();
        let (muted, border) = (theme.muted_foreground, theme.border);
        let ground = ui::mix(theme.group_box, gpui::transparent_black(), 0.3);
        let mode = |id: &'static str, label: &'static str, chosen: bool| {
            let button = ui::button(id, None, label);
            if chosen { button } else { button.outline() }
        };
        let term = |name: &'static str, words: Vec<String>, first: bool| {
            div()
                .flex()
                .flex_col()
                .gap(rems(0.25))
                .px(rems(0.75))
                .py(rems(0.625))
                .when(!first, |row| row.border_t_1().border_color(border))
                .child(
                    div()
                        .text_size(rems(0.875))
                        .font_weight(FontWeight::MEDIUM)
                        .child(name),
                )
                .children(
                    words
                        .into_iter()
                        .map(|text| div().text_size(rems(0.75)).text_color(muted).child(text)),
                )
        };
        let mut prompts = vec!["Lunport may ask for credentials, 2FA, server identity verification or a PAM grant in either mode.".to_owned()];
        if let Some(notice) = status
            .map(|status| status.noninteractive_credentials_notice.clone())
            .filter(|notice| !notice.is_empty())
        {
            prompts.push(notice);
        }
        settings_section(
            "AI operation approval",
            "Choose how this device reviews requests from its AI tools. Switching mode cancels active requests.",
            true,
            cx,
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(rems(0.5))
                .child(mode("ai-mode-ask", "Ask", !auto && !unknown).disabled(unknown || !auto).on_click(cx.listener(
                    |this, _, window, cx| {
                        this.risk = None;
                        this.change(|core| core.set_ai_approval_mode(ApprovalMode::Ask, false), window, cx);
                    },
                )))
                .child(mode("ai-mode-auto", "Auto-log", auto).disabled(unknown || auto).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.risk = Some(false);
                        cx.notify();
                    },
                ))),
        )
        .child(
            div()
                .mt(rems(1.))
                .flex()
                .flex_col()
                .border_1()
                .border_color(border)
                .rounded(rems(0.5))
                .bg(ground)
                .child(term(
                    "Follows the selected mode",
                    vec!["Ask shows the command, paths or SQL before it runs. Auto-log runs ordinary SSH commands, transfers, direct SQL reads and tunnel or database starts without per-operation review.".into()],
                    true,
                ))
                .child(term(
                    "Always asks",
                    vec!["Direct SQL writes, dedicated sudo commands and changes to saved connection records require approval. Production SQL writes also request system authorization where available.".into()],
                    false,
                ))
                .child(term("Connection prompts", prompts, false)),
        )
    }

    /// The confirmation that Auto-log may run requests without review, over the window.
    fn risk_dialog(
        &self,
        acknowledged: bool,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let view = cx.weak_entity();
        let body = ui::dialog_body("ai-risk-body").child(
            div().text_size(rems(0.875)).line_height(relative(1.4)).child(
                Checkbox::new("ai-risk-understood")
                    .small()
                    .checked(acknowledged)
                    .label("I understand that Auto-log can change or expose data without per-operation review.")
                    .on_click(cx.listener(|this, checked: &bool, _, cx| {
                        this.risk = Some(*checked);
                        cx.notify();
                    })),
            ),
        );
        let footer = ui::dialog_footer(
            div()
                .child(
                    ui::button("ai-risk-cancel", None, "Cancel")
                        .outline()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.risk = None;
                            cx.notify();
                        })),
                )
                .child(
                    ui::button("ai-risk-enable", None, "Enable Auto-log")
                        .primary()
                        .disabled(!acknowledged)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.risk = None;
                            this.change(
                                move |core| {
                                    core.set_ai_approval_mode(ApprovalMode::AutoLog, acknowledged)
                                },
                                window,
                                cx,
                            );
                        })),
                ),
            cx,
        );
        // This layer escapes a scrolling parent. Keep menus and text inputs outside it.
        gpui::deferred(ui::layer(
            "ai-risk-layer",
            window,
            move |_, cx| {
                let _ = view.update(cx, |this, cx| {
                    this.risk = None;
                    cx.notify();
                });
            },
            ui::dialog(
                "ai-risk",
                24.,
                [
                    ui::dialog_header(
                        "Allow AI operations without review?",
                        Some("Auto-log lets local AI clients execute ordinary shell commands and transfer files on allowed hosts, including current and future Group members. It also lets them start tunnels or databases and run direct SQL reads on allowed databases without asking you first. The dedicated sudo tool still asks each time, but ordinary commands can also use sudo if the remote account permits it. Commands can delete files or change services, and transfers can replace remote files or copy files to this computer. The audit records public metadata, not command output or file contents; logging cannot undo an action.".into()),
                        cx,
                    )
                    .into_any_element(),
                    body.into_any_element(),
                    footer.into_any_element(),
                ],
                cx,
            ),
        ))
        .with_priority(1)
        .into_any_element()
    }

    fn clients(&self, status: Option<&McpStatus>, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (muted, border, primary, success, danger) = (
            theme.muted_foreground,
            theme.border,
            theme.primary,
            theme.success,
            theme.danger,
        );
        let muted_ground = ui::mix(theme.muted, gpui::transparent_black(), 0.3);
        let accent = theme.accent;
        let mut section = settings_section(
            "Connect an AI tool",
            "Add Lunport to a local AI tool. Manage its shared policy in Resources and Approvals.",
            true,
            cx,
        );
        let setup = self.setup.as_ref();
        if setup.is_some_and(|setup| setup.sandbox) {
            section = section.child(
                div()
                    .mb(rems(0.75))
                    .p(rems(0.75))
                    .border_1()
                    .border_color(border)
                    .rounded(rems(0.4))
                    .bg(muted_ground)
                    .text_size(rems(0.75))
                    .text_color(muted)
                    .child("Development preview uses sandbox client settings. External app installation is disabled."),
            );
        }
        let state_of = |client: Option<SetupClient>| {
            client.and_then(|client| setup?.clients.iter().find(|row| row.client == client))
        };
        let mut grid = div().grid().grid_cols(3).gap(rems(0.5));
        for (index, (client, name, _)) in CLIENTS.into_iter().enumerate() {
            let chosen = self.client == client;
            let state = state_of(client).map(|row| row.state.as_str());
            let detail = match (client, setup) {
                (None, _) => "Any local AI client",
                (_, None) => "Checking…",
                (_, Some(_)) => state_label(state.unwrap_or("")),
            };
            let configured = state == Some("configured");
            grid = grid.child(
                div()
                    .id(ElementId::NamedInteger("ai-client".into(), index as u64))
                    .min_w_0()
                    .px(rems(0.75))
                    .py(rems(0.625))
                    .border_1()
                    .rounded(rems(0.5))
                    .cursor_pointer()
                    .when(chosen, |card| {
                        card.border_color(primary.opacity(0.6))
                            .bg(primary.opacity(0.1))
                    })
                    .when(!chosen, |card| {
                        card.border_color(border).hover(move |card| card.bg(accent))
                    })
                    .when(self.busy, |card| card.opacity(0.5))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if this.busy {
                            return;
                        }
                        this.client = client;
                        this.manual = client.is_none();
                        this.notice = None;
                        this.copied = None;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(rems(0.5))
                            .text_size(rems(0.875))
                            .font_weight(FontWeight::MEDIUM)
                            .child(name)
                            .when(configured, |line| {
                                line.child(ui::icon("check").size(rems(0.875)).text_color(success))
                            }),
                    )
                    .child(
                        div()
                            .mt(rems(0.25))
                            .text_size(rems(0.75))
                            .text_color(muted)
                            .child(detail),
                    ),
            );
        }
        section = section.child(grid);
        let chosen = state_of(self.client);
        let state = chosen.map(|row| row.state.as_str()).unwrap_or("");
        let description = CLIENTS
            .iter()
            .find(|(client, _, _)| *client == self.client)
            .map_or("", |(_, _, description)| description);
        let mut body =
            div()
                .mt(rems(0.75))
                .flex()
                .flex_col()
                .gap(rems(0.75))
                .child(div().text_size(rems(0.875)).text_color(muted).child(
                    if state == "configured" {
                        next_step(self.client)
                    } else {
                        description
                    },
                ))
                .children(chosen.and_then(|row| row.message.as_ref()).map(|message| {
                    div()
                        .text_size(rems(0.875))
                        .text_color(muted)
                        .child(shown(message))
                }))
                .children(self.error.clone().map(|error| {
                    div()
                        .text_size(rems(0.875))
                        .text_color(danger)
                        .child(shown(&error))
                }))
                .children(
                    self.notice
                        .clone()
                        .map(|notice| div().text_size(rems(0.875)).text_color(muted).child(notice)),
                );
        if let Some(client) = self.client {
            let external = matches!(client, SetupClient::Cursor | SetupClient::Vscode);
            let sandbox = setup.is_some_and(|setup| setup.sandbox);
            let icon = if state == "configured" {
                Some("check")
            } else if external {
                Some("arrow-up-right")
            } else {
                None
            };
            body = body.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(rems(0.5))
                    .child(
                        ui::button(
                            "ai-client-add",
                            icon,
                            if self.busy {
                                "Adding…".to_owned()
                            } else {
                                add_label(state, client)
                            },
                        )
                        .primary()
                        .disabled(
                            setup.is_none()
                                || self.busy
                                || matches!(state, "configured" | "unavailable")
                                || (external && sandbox),
                        )
                        .on_click(cx.listener(|this, _, _, cx| this.add_client(cx))),
                    )
                    .child(
                        ui::small_button("ai-client-refresh", Some("refresh-cw"), "Refresh status")
                            .ghost()
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _, _, cx| this.inspect_clients(cx))),
                    ),
            );
        }
        body = body
            .child(hint(
                "Configured means the settings are saved. Open your AI tool to load Lunport; resource access and approvals are managed in their own tabs.",
                cx,
            ))
            .children(status.map(|status| {
                hint(
                    if !status.enabled {
                        "AI access is off. Turn it on when you’re ready to use connected tools.".to_owned()
                    } else if !status.bridge_active {
                        "The local AI service is unavailable.".to_owned()
                    } else if let Some(at) = status.last_client_at_ms {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64;
                        recorded_time(at, now).map_or_else(
                            || "An AI tool has used Lunport since it started.".to_owned(),
                            |time| format!("Last AI tool activity {}", time.full),
                        )
                    } else {
                        "Ready for a local AI tool to connect.".to_owned()
                    },
                    cx,
                )
            }));
        section = section.child(body);
        let manual = div()
            .mt(rems(1.))
            .pt(rems(0.75))
            .border_t_1()
            .border_color(border)
            .flex()
            .flex_col()
            .child(
                div()
                    .id("ai-client-manual")
                    .flex()
                    .items_center()
                    .gap(rems(0.25))
                    .cursor_pointer()
                    .text_size(rems(0.875))
                    .text_color(muted)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.manual = !this.manual;
                        cx.notify();
                    }))
                    .child(
                        ui::icon(if self.manual {
                            "chevron-down"
                        } else {
                            "chevron-right"
                        })
                        .size(rems(0.875)),
                    )
                    .child("Manual setup & other agents"),
            );
        section.child(if self.manual {
            manual.child(self.manual_setup(chosen.and_then(|row| row.config_path.clone()), cx))
        } else {
            manual
        })
    }

    fn manual_setup(&self, config_path: Option<String>, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (muted, border) = (theme.muted_foreground, theme.border);
        let ground = ui::mix(theme.muted, gpui::transparent_black(), 0.3);
        let mono = ui::mono(cx);
        let executable = self
            .setup
            .as_ref()
            .map(|setup| setup.executable.clone())
            .unwrap_or_default();
        let (format, _) = FORMATS[self.format];
        let configuration = self.configuration(format);
        let copied = |what: &str| self.copied == Some(what);
        let code_box = |text: String| {
            div()
                .flex_1()
                .min_w_0()
                .p(rems(0.5))
                .border_1()
                .border_color(border)
                .rounded(rems(0.25))
                .bg(ground)
                .font_family(mono.clone())
                .text_size(rems(0.75))
                .child(text)
        };
        let copy_button =
            |id: &'static str, what: &'static str, text: String, cx: &mut Context<Self>| {
                gpui_component::button::Button::new(id)
                    .ghost()
                    .size(rems(2.))
                    .icon(ui::icon(if copied(what) { "check" } else { "copy" }).size(rems(0.875)))
                    .tooltip(what)
                    .disabled(text.is_empty())
                    .on_click(cx.listener(move |this, _, _, cx| this.copy(what, text.clone(), cx)))
            };
        let mut part = div()
            .mt(rems(0.75))
            .flex()
            .flex_col()
            .gap(rems(0.75))
            .child(hint("For agents that support local MCP (stdio) on this computer. No Lunport API key is needed.", cx))
            .child(hint(
                "New server name: lunport. Setups from earlier versions are still recognized under their previous server name or program path; Repair setup moves them to this name and program.",
                cx,
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Select::new(&self.formats).w_full().h(rems(2.)).text_size(rems(0.875))),
                    )
                    .child(
                        gpui_component::button::Button::new("ai-client-copy")
                            .outline()
                            .size(rems(2.))
                            .icon(
                                ui::icon(if copied("Configuration") { "check" } else { "copy" })
                                    .size(rems(1.)),
                            )
                            .tooltip("Copy MCP configuration")
                            .disabled(configuration.is_err())
                            .on_click(cx.listener(move |this, _, _, cx| match this.configuration(format) {
                                Ok(text) => this.copy("Configuration", text, cx),
                                Err(error) => {
                                    this.error = Some(error);
                                    cx.notify();
                                }
                            })),
                    ),
            )
            .child(
                div()
                    .p(rems(0.75))
                    .border_1()
                    .border_color(border)
                    .rounded(rems(0.5))
                    .bg(ground)
                    .font_family(mono.clone())
                    .text_size(rems(0.75))
                    .children(match &configuration {
                        Ok(text) => text.lines().map(|line| div().min_h(rems(1.)).child(line.to_owned())).collect::<Vec<_>>(),
                        Err(error) => vec![div().child(shown(error))],
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.25))
                    .text_size(rems(0.75))
                    .child(div().text_color(muted).child("Command"))
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .gap(rems(0.5))
                            .child(code_box(if executable.is_empty() { "Loading…".into() } else { shown(&executable) }))
                            .child(copy_button("ai-copy-command", "Command path", executable.clone(), cx)),
                    )
                    .child(div().text_color(muted).child("Arguments: --mcp")),
            );
        if let Some(command) = self
            .client
            .and_then(|client| terminal_setup(&executable, client))
        {
            part = part.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.25))
                    .child(hint(
                        if cfg!(windows) {
                            "Optional terminal setup · PowerShell"
                        } else {
                            "Optional terminal setup"
                        },
                        cx,
                    ))
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .gap(rems(0.5))
                            .child(code_box(shown(&command)))
                            .child(copy_button(
                                "ai-copy-setup",
                                "Setup command",
                                command.clone(),
                                cx,
                            )),
                    ),
            );
        }
        part.children(config_path.map(|path| hint(format!("Settings file: {}", shown(&path)), cx)))
    }

    fn activity_summary(&self, status: Option<&McpStatus>, cx: &mut Context<Self>) -> Div {
        let latest = status.and_then(|status| status.recent.first());
        let line = match latest {
            None => "No AI activity yet".to_owned(),
            Some(latest) => {
                let (kind, label) = result(latest);
                let (before, host) = title(latest, kind);
                let what = format!("{before}{host} · {label}");
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                match recorded_time(entry_time(latest), now) {
                    None => format!("Last: {what}"),
                    Some(time) => {
                        let day = if matches!(time.day.as_str(), "Today" | "Yesterday") {
                            time.day.to_lowercase()
                        } else {
                            time.day
                        };
                        format!("Last: {day} {} · {what}", time.minutes)
                    }
                }
            }
        };
        let theme = cx.theme();
        let (muted, danger) = (theme.muted_foreground, theme.danger);
        settings_section(
            "Activity",
            "See the outcome of each recorded AI request.",
            false,
            cx,
        )
        .children(
            status
                .and_then(|status| status.audit_error.clone())
                .map(|error| {
                    div()
                        .mb(rems(0.5))
                        .text_size(rems(0.75))
                        .text_color(danger)
                        .child(format!(
                            "Audit persistence error: {}. Completed commands are not retried.",
                            shown(&error)
                        ))
                }),
        )
        .child(
            settings_group(cx).child(
                div()
                    .min_h(rems(3.4))
                    .p(rems(0.8))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(rems(1.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .items_start()
                            .gap(rems(0.5))
                            .child(
                                div()
                                    .mt(rems(0.125))
                                    .child(ui::icon("bot").size(rems(1.)).text_color(muted)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(rems(0.875))
                                    .line_height(relative(1.5))
                                    .child(line),
                            ),
                    )
                    .child(
                        ui::small_button("ai-open-activity", None, "Open AI activity")
                            .outline()
                            .on_click(|_, _, cx| {
                                crate::connections::open_in_library(
                                    crate::connections::Open::Activity,
                                    cx,
                                )
                            }),
                    ),
            ),
        )
    }

    /// The transfer limit's section, which the Connections category shows: the limit holds for the person's own transfers too.
    pub(super) fn file_transfers(&self, cx: &mut Context<Self>) -> Div {
        let unknown = self.status.is_none();
        let (muted, danger) = (cx.theme().muted_foreground, cx.theme().danger);
        let note = self.limit_note.clone().map(|(text, failed)| {
            div()
                .mt(rems(0.5))
                .text_size(rems(0.8))
                .text_color(if failed { danger } else { muted })
                .child(text)
        });
        settings_section(
            "File transfers",
            "Set the largest single file you or an AI client can upload or download through Lunport SCP on this device.",
            false,
            cx,
        )
        .child(settings_group(cx).child(settings_row(
            "Single-file transfer limit",
            Some("1–10,240 MiB. The default is 1,024 MiB; changing the limit cancels active AI transfers and applies to new Files transfers."),
            div()
                .flex()
                .items_center()
                .gap(rems(0.5))
                .child(
                    div()
                        .w(rems(7.))
                        .child(Input::new(&self.limit).h(rems(2.)).text_size(rems(0.875)).disabled(unknown)),
                )
                .child(div().text_size(rems(0.875)).text_color(cx.theme().muted_foreground).child("MiB"))
                .child(
                    ui::small_button("ai-limit-save", None, "Save limit")
                        .outline()
                        .disabled(unknown)
                        .on_click(cx.listener(|this, _, window, cx| this.save_limit(window, cx))),
                )
                .into_any_element(),
            cx,
        )))
        .children(note)
    }
}

/// The single-file transfer limit the field holds, in MiB, when it is one Lunport accepts: 1 to 10,240.
fn transfer_limit(text: &str) -> Option<u32> {
    text.trim().parse().ok().filter(|limit| (1..=10_240).contains(limit))
}

/// A section of the settings: a heading over what it is for, under a rule unless it is the first.
fn settings_section(title: &'static str, description: &'static str, first: bool, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .when(!first, |section| {
            section
                .pt(rems(1.1))
                .border_t_1()
                .border_color(theme.border)
        })
        .child(
            div()
                .mb(rems(0.7))
                .child(
                    div()
                        .text_size(rems(0.95))
                        .line_height(relative(1.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title),
                )
                .child(
                    div()
                        .max_w(rems(42.))
                        .mt(rems(0.35))
                        .text_size(rems(0.8))
                        .line_height(relative(1.6))
                        .text_color(theme.muted_foreground)
                        .child(description),
                ),
        )
}

/// Settings rows in a rounded card, each under a hairline.
fn settings_group(cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .flex()
        .flex_col()
        .overflow_hidden()
        .border_1()
        .border_color(theme.border)
        .rounded(rems(0.5))
        .bg(theme.group_box)
}

/// A setting: its label over what it does, and its control at the right.
fn settings_row(
    label: &'static str,
    description: Option<&'static str>,
    control: AnyElement,
    cx: &App,
) -> Div {
    div()
        .min_h(rems(3.4))
        .p(rems(0.8))
        .flex()
        .items_center()
        .justify_between()
        .gap(rems(1.))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .text_size(rems(0.875))
                        .line_height(relative(1.5))
                        .child(label),
                )
                .children(description.map(|description| {
                    div()
                        .mt(rems(0.25))
                        .text_size(rems(0.75))
                        .line_height(relative(1.6))
                        .text_color(cx.theme().muted_foreground)
                        .child(description)
                })),
        )
        .child(div().flex_none().flex().items_center().child(control))
}

fn hint(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .text_size(rems(0.75))
        .line_height(relative(1.5))
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

fn empty_line(text: &'static str, cx: &App) -> Div {
    div()
        .px(rems(1.))
        .py(rems(2.))
        .text_center()
        .text_size(rems(0.875))
        .text_color(cx.theme().muted_foreground)
        .child(text)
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

/// How the host `host` stands, by the hosts' grants: a database that names none goes through none.
fn route_access(host: Option<&str>, hosts: &[ai::AccessRow]) -> RouteAccess {
    let Some(host) = host else {
        return RouteAccess::Open;
    };
    match hosts.iter().find(|row| row.id == host) {
        None => RouteAccess::Missing,
        Some(row) if row.allowed || row.inherited => RouteAccess::Open,
        Some(_) => RouteAccess::Refused,
    }
}

/// What keeps an AI client from a database whatever its own grant says. `on` is whether AI access is on, `None` while that is
/// not known.
pub(crate) fn access_block(on: Option<bool>, route: RouteAccess) -> Option<&'static str> {
    match (on, route) {
        (None, _) => Some("Status unavailable"),
        (Some(false), _) => Some("Paused"),
        (Some(true), RouteAccess::Missing) => Some("Route unavailable"),
        (Some(true), RouteAccess::Refused) => Some("Blocked by route"),
        (Some(true), RouteAccess::Open) => None,
    }
}

/// What a database's Direct SQL line says: `granted` is whether its own grant is on.
pub(crate) fn sql_status(on: Option<bool>, granted: bool, route: RouteAccess) -> &'static str {
    match on {
        None => "Status unavailable",
        Some(_) if !granted => "Not granted",
        Some(_) => access_block(on, route).unwrap_or("Allowed"),
    }
}

/// What a host's or a Group's badge says. A grant does nothing while AI access is off, so it reads as paused, as a database's does.
fn access_label(on: Option<bool>, allowed: bool, partial: bool) -> &'static str {
    match on {
        None => "Unavailable",
        Some(false) if allowed || partial => "Paused",
        Some(_) if allowed => "Allowed",
        Some(true) if partial => "Partial",
        Some(_) => "Not allowed",
    }
}

/// Whether a host or Group is allowed, as a badge: tinted with the success colour when it is, the primary one when only some of a
/// Group's members are, and plain while AI access is off or its status is not known (`on`).
fn access_badge(on: Option<bool>, allowed: bool, partial: bool, cx: &App) -> Div {
    let theme = cx.theme();
    let tint = |color: Hsla| (color.opacity(0.25), color.opacity(0.1), color);
    let live = on == Some(true);
    let (line, ground, text) = if live && allowed {
        tint(theme.success)
    } else if live && partial {
        tint(theme.primary)
    } else {
        (theme.border, gpui::transparent_black(), theme.foreground)
    };
    div()
        .flex_none()
        .h(rems(1.25))
        .px(rems(0.5))
        .flex()
        .items_center()
        .gap(rems(0.25))
        .border_1()
        .border_color(line)
        .rounded(rems(1.3))
        .bg(ground)
        .text_size(rems(0.75))
        .line_height(relative(1.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(text)
        .when(live && allowed, |badge| {
            badge.child(ui::icon("check").size(rems(0.75)))
        })
        .child(access_label(on, allowed, partial))
}

impl Render for AiAccess {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.polling && !self.fixed {
            self.polling = true;
            cx.spawn(async move |view, cx| {
                loop {
                    cx.background_executor().timer(REFRESH).await;
                    let Ok((core, generation, revision)) = view.update(cx, |this, _| {
                        (
                            this.core.clone(),
                            this.library_generation.clone(),
                            this.revision,
                        )
                    }) else {
                        break;
                    };
                    let reading = cx
                        .background_executor()
                        .spawn(async move { Reading::take(&core, generation.as_deref()) })
                        .await;
                    let Some(window) = cx
                        .update(|cx| cx.global::<Settings>().window)
                        .ok()
                        .flatten()
                    else {
                        break;
                    };
                    if window
                        .update(cx, |_, window, cx| {
                            view.update(cx, |this, cx| {
                                // A change made while the owner was read shows a newer status than this reading, and one
                                // equal to what the page shows is not drawn again.
                                if this.revision == revision
                                    && reading.changes(this.mark.as_deref(), &this.rows)
                                {
                                    this.read(reading, window, cx);
                                }
                            })
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            })
            .detach();
        }
        let status = self.status.clone();
        let theme = cx.theme();
        let (warning, danger) = (theme.warning, theme.danger);
        let enabled = status.as_ref().is_some_and(|status| status.enabled);
        let mut access = settings_group(cx).child(settings_row(
            "Enable AI access",
            Some("Controls local MCP requests on this device. Turning it off cancels pending requests and keeps your saved rules."),
            Switch::new("ai-enabled")
                .checked(enabled)
                .disabled(status.is_none())
                .on_click(cx.listener(|this, enabled: &bool, window, cx| {
                    let enabled = *enabled;
                    this.change(move |core| core.set_ai_enabled(enabled), window, cx);
                }))
                .into_any_element(),
            cx,
        ));
        if status.is_none() {
            access = access.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(rems(0.5))
                    .px(rems(0.75))
                    .py(rems(0.5))
                    .border_t_1()
                    .border_color(theme.border)
                    .text_size(rems(0.875))
                    .text_color(danger)
                    .child("AI access status is unavailable.")
                    .child(
                        ui::small_button("ai-status-retry", None, "Retry")
                            .outline()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.error = None;
                                this.reload(window, cx);
                            })),
                    ),
            );
        } else if enabled && !status.as_ref().is_some_and(|status| status.bridge_active) {
            access = access.child(
                div()
                    .px(rems(0.75))
                    .py(rems(0.5))
                    .border_t_1()
                    .border_color(theme.border)
                    .text_size(rems(0.75))
                    .text_color(warning)
                    .child(
                        "The local AI service is unavailable. Restart Lunport to connect tools.",
                    ),
            );
        }
        let content = match self.tab {
            Tab::Resources => self.resources(cx),
            Tab::Approvals => self.approvals(status.as_ref(), cx),
            Tab::Clients => self.clients(status.as_ref(), cx),
        };
        let dialog = self
            .risk
            .map(|acknowledged| self.risk_dialog(acknowledged, window, cx));
        let migration = self
            .migration
            .clone()
            .filter(|notice| shows_notice(Some(notice), self.migration_seen.as_deref()))
            .map(|notice| {
                migration_card(
                    &notice,
                    cx.listener(|this, _, _, cx| this.dismiss_migration(cx)),
                    false,
                    cx,
                )
            });
        div()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(rems(1.6))
            .children(migration)
            .child(access)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(1.))
                    .child(self.tabs(cx))
                    .child(content),
            )
            .child(self.activity_summary(status.as_ref(), cx))
            .children(dialog)
    }
}

#[cfg(debug_assertions)]
mod preview {
    use super::*;
    use lunport_service::desktop_core::ai::{AccessRow, ClientSetup, GroupAccessRow, HostScope};
    use lunport_service::identity_migration::McpFailure;
    use lunport_service::mcp::{McpAuditEntry, McpReview};

    const EXECUTABLE: &str = "/Applications/Lunport.app/Contents/MacOS/lunport";

    /// The AI access state the preview was started on, after `settings-`: `ai-hosts`, `ai-databases`, `ai-approvals`,
    /// `ai-autolog`, `ai-clients`, `ai-manual`, `ai-migration` or any other `ai-` name for the Groups.
    pub(super) fn state() -> Option<String> {
        let mut args = std::env::args().skip_while(|arg| arg != "--preview");
        args.next()?;
        args.next()?
            .strip_prefix("settings-")
            .filter(|state| state.starts_with("ai-"))
            .map(str::to_owned)
    }

    /// The configuration of a made-up installation, as the core writes it.
    pub(super) fn configuration(format: SetupFormat) -> String {
        match format {
            SetupFormat::Toml => {
                format!("[mcp_servers.lunport]\ncommand = \"{EXECUTABLE}\"\nargs = [\"--mcp\"]\n")
            }
            SetupFormat::Json => serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {"lunport": {"command": EXECUTABLE, "args": ["--mcp"]}}
            }))
            .unwrap_or_default(),
            SetupFormat::Vscode => serde_json::to_string_pretty(&serde_json::json!({
                "servers": {"lunport": {"type": "stdio", "command": EXECUTABLE, "args": ["--mcp"]}}
            }))
            .unwrap_or_default(),
        }
    }

    pub(super) fn apply(
        page: &mut AiAccess,
        state: &str,
        window: &mut Window,
        cx: &mut Context<AiAccess>,
    ) {
        page.fixed = true;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let space = || HostScope::Space {
            space_id: "preview-space".into(),
        };
        let group = |id: &str, name: &str, scope: HostScope, allowed: bool| GroupAccessRow {
            id: id.into(),
            scope,
            name: name.into(),
            allowed,
        };
        let row = |id: &str, name: &str, allowed: bool, inherited: bool| AccessRow {
            id: id.into(),
            name: name.into(),
            allowed,
            inherited,
        };
        page.rows = Some(AccessRows {
            generation: "preview".into(),
            groups: vec![
                group("group-production", "Production", space(), true),
                group("group-databases", "Databases", space(), false),
                group("group-staging", "Staging", HostScope::Local, false),
            ],
            hosts: vec![
                row("host-web-1", "web-1", false, true),
                row("host-web-2", "web-2", true, false),
                row("host-web-3", "web-3", false, false),
                row("host-db-1", "db-1", true, true),
            ],
            databases: vec![
                row("database-orders", "Orders", true, false),
                row("database-analytics", "Analytics", false, false),
            ],
        });
        let place = |name: &str, parent: Option<&str>, synced: bool| GroupPlace {
            name: name.into(),
            parent: parent.map(str::to_owned),
            synced,
        };
        let host = |address: &str, group: Option<&str>| HostPlace {
            address: address.into(),
            group: group.map(str::to_owned),
        };
        let database = |target: &str, route: &str, kind: &str| DatabasePlace {
            target: target.into(),
            route: route.into(),
            kind: kind.into(),
            sql: true,
            route_host: None,
        };
        page.library = Library {
            groups: HashMap::from([
                ("group-production".into(), place("Production", None, true)),
                (
                    "group-databases".into(),
                    place("Databases", Some("group-production"), true),
                ),
                ("group-staging".into(), place("Staging", None, false)),
            ]),
            hosts: HashMap::from([
                (
                    "host-web-1".into(),
                    host(
                        "frank_example_com@web-1.example.com:22",
                        Some("group-production"),
                    ),
                ),
                (
                    "host-web-2".into(),
                    host("frank@web-2.example.com:22", Some("group-staging")),
                ),
                (
                    "host-web-3".into(),
                    host("frank@web-3.example.com:2222", None),
                ),
                (
                    "host-db-1".into(),
                    host("ops@db-1.example.com:22", Some("group-databases")),
                ),
            ]),
            databases: HashMap::from([
                (
                    "database-orders".into(),
                    database(
                        "acme-prod-123456:us-central1:orders",
                        "Through web-1",
                        "Cloud SQL for PostgreSQL",
                    ),
                ),
                (
                    "database-analytics".into(),
                    database(
                        "analytics@db-1.example.com:5432",
                        "Public address",
                        "PostgreSQL",
                    ),
                ),
            ]),
        };
        let latest = McpAuditEntry {
            client: "mcp".into(),
            id: "preview-uptime".into(),
            host_id: Some("host-web-1".into()),
            alias: "web-1".into(),
            command: "uptime".into(),
            outcome: "allowed".into(),
            ended: Some("exited".into()),
            exit_code: Some(0),
            requested_by: vec!["Terminal".into(), "Claude Code".into()],
            at_ms: now.saturating_sub(4 * 60_000 + 1_200),
            completed_at_ms: now.saturating_sub(4 * 60_000),
            review: Some(McpReview::Approved),
            ..Default::default()
        };
        page.status = Some(McpStatus {
            noninteractive_credentials_supported: false,
            noninteractive_credentials_notice: String::new(),
            approval_mode: ApprovalMode::Ask,
            max_transfer_mib: 1024,
            audit_error: None,
            enabled: true,
            bridge_active: true,
            allowed_hosts: vec!["host-web-2".into(), "host-db-1".into()],
            allowed_groups: vec!["group-production".into()],
            allowed_databases: vec!["database-orders".into()],
            pending: vec![],
            recent: vec![latest],
            executable: EXECUTABLE.into(),
            last_client_at_ms: Some(now.saturating_sub(4 * 60_000)),
        });
        let client = |client: SetupClient, state: &str, config_path: Option<&str>| ClientSetup {
            client,
            state: state.into(),
            message: None,
            config_path: config_path.map(str::to_owned),
        };
        page.setup = Some(SetupOverview {
            sandbox: false,
            executable: EXECUTABLE.into(),
            clients: vec![
                client(
                    SetupClient::Codex,
                    "configured",
                    Some("~/.codex/config.toml"),
                ),
                client(SetupClient::ClaudeCode, "not_added", Some("~/.claude.json")),
                client(SetupClient::ClaudeDesktop, "disabled", None),
                client(SetupClient::Cursor, "external", None),
                client(SetupClient::Vscode, "needs_repair", None),
            ],
        });
        page.limit_shown = Some(1024);
        page.limit
            .update(cx, |input, cx| input.set_value("1024", window, cx));
        match state {
            "ai-hosts" => page.show(View::Hosts, window, cx),
            "ai-databases" => page.show(View::Databases, window, cx),
            "ai-approvals" => page.tab = Tab::Approvals,
            "ai-autolog" => {
                page.tab = Tab::Approvals;
                page.risk = Some(true);
            }
            "ai-clients" => page.tab = Tab::Clients,
            "ai-manual" => {
                page.tab = Tab::Clients;
                page.client = Some(SetupClient::ClaudeCode);
                page.manual = true;
            }
            "ai-migration" => {
                page.migration = Some(McpNotice {
                    updated: vec![SetupClient::Codex, SetupClient::ClaudeCode],
                    failed: vec![McpFailure {
                        client: Some(SetupClient::ClaudeDesktop),
                        reason: "Its settings file could not be read: Permission denied (os error 13).".into(),
                    }],
                });
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lunport_service::identity_migration::McpFailure;
    use lunport_service::desktop_core::sql::ports::DatabaseEnvironment;

    #[test]
    fn a_transfer_limit_is_a_whole_number_of_mib_within_the_range() {
        assert_eq!(transfer_limit("1024"), Some(1024));
        assert_eq!(transfer_limit(" 1 "), Some(1));
        assert_eq!(transfer_limit("10240"), Some(10_240));
        assert_eq!(transfer_limit("0"), None);
        assert_eq!(transfer_limit("10241"), None);
        assert_eq!(transfer_limit("1.5"), None);
        assert_eq!(transfer_limit(""), None);
    }

    #[test]
    fn a_database_is_blocked_by_a_route_host_the_client_is_not_allowed() {
        use RouteAccess::{Missing, Open, Refused};
        assert_eq!(sql_status(None, true, Open), "Status unavailable");
        assert_eq!(sql_status(Some(true), false, Refused), "Not granted");
        assert_eq!(sql_status(Some(false), true, Refused), "Paused");
        assert_eq!(sql_status(Some(true), true, Missing), "Route unavailable");
        assert_eq!(sql_status(Some(true), true, Refused), "Blocked by route");
        assert_eq!(sql_status(Some(true), true, Open), "Allowed");
        assert_eq!(access_block(Some(true), Open), None);
        assert_eq!(access_block(Some(false), Open), Some("Paused"));
    }

    #[test]
    fn a_route_host_is_open_when_allowed_itself_or_through_a_group() {
        let row = |id: &str, allowed, inherited| ai::AccessRow { id: id.into(), name: id.into(), allowed, inherited };
        let hosts = [row("host-own", true, false), row("host-group", false, true), row("host-none", false, false)];
        assert_eq!(route_access(None, &hosts), RouteAccess::Open);
        assert_eq!(route_access(Some("host-own"), &hosts), RouteAccess::Open);
        assert_eq!(route_access(Some("host-group"), &hosts), RouteAccess::Open);
        assert_eq!(route_access(Some("host-none"), &hosts), RouteAccess::Refused);
        assert_eq!(route_access(Some("host-gone"), &hosts), RouteAccess::Missing);
    }

    #[test]
    fn a_grant_reads_as_paused_while_ai_access_is_off() {
        assert_eq!(access_label(None, true, false), "Unavailable");
        assert_eq!(access_label(Some(true), true, false), "Allowed");
        assert_eq!(access_label(Some(true), false, true), "Partial");
        assert_eq!(access_label(Some(true), false, false), "Not allowed");
        assert_eq!(access_label(Some(false), true, false), "Paused");
        assert_eq!(access_label(Some(false), false, true), "Paused");
        assert_eq!(access_label(Some(false), false, false), "Not allowed");
    }

    #[test]
    fn a_direct_sql_grant_is_offered_for_every_database_lunport_can_query() {
        let place = |kind: &str, supports_console| {
            DatabasePlace::of(&DatabaseSummary {
                environment: DatabaseEnvironment::Prod,
                id: "database-orders".into(),
                supports_console,
                name: "Orders".into(),
                target: "acme-prod-123456:us-central1:orders".into(),
                route: "Via web-1".into(),
                kind: kind.into(),
            })
        };
        assert!(place("Cloud SQL for PostgreSQL", true).grants_sql());
        assert!(place("PostgreSQL", true).grants_sql());
        assert!(!place("MySQL", false).grants_sql());
    }

    #[test]
    fn names_are_listed_as_a_sentence_says_them() {
        assert_eq!(listed(&[]), "");
        assert_eq!(listed(&["Codex"]), "Codex");
        assert_eq!(listed(&["Codex", "Claude Code"]), "Codex and Claude Code");
        assert_eq!(
            listed(&["Codex", "Claude Code", "Claude Desktop"]),
            "Codex, Claude Code and Claude Desktop"
        );
    }

    #[test]
    fn a_dismissed_notice_comes_back_only_for_something_that_newly_fails() {
        let failing = |clients: &[Option<SetupClient>]| McpNotice {
            updated: vec![],
            failed: clients
                .iter()
                .map(|client| McpFailure {
                    client: *client,
                    reason: "busy".into(),
                })
                .collect(),
        };
        assert!(!shows_notice(None, None));
        assert!(shows_notice(Some(&failing(&[])), None));
        assert!(!shows_notice(Some(&failing(&[])), Some(&[])));
        let code = Some(SetupClient::ClaudeCode);
        assert!(!shows_notice(Some(&failing(&[code])), Some(&[code])));
        assert!(shows_notice(
            Some(&failing(&[code, Some(SetupClient::Codex)])),
            Some(&[code])
        ));
        assert!(shows_notice(Some(&failing(&[None])), Some(&[code])));
        assert!(!shows_notice(Some(&failing(&[None])), Some(&[None])));
    }

    fn reading(mark: &str, rows: Option<AccessRows>, places: bool) -> Reading {
        Reading {
            status: Err(mark.into()),
            rows,
            library: places.then(Library::default),
            mark: mark.into(),
        }
    }
    fn grants(generation: &str) -> Option<AccessRows> {
        Some(AccessRows {
            generation: generation.into(),
            ..Default::default()
        })
    }

    #[test]
    fn a_reading_equal_to_what_the_page_shows_changes_nothing() {
        assert!(!reading("on", grants("7"), false).changes(Some("on"), &grants("7")));
        assert!(!reading("offline", None, false).changes(Some("offline"), &None));
    }

    #[test]
    fn another_status_other_grants_and_places_read_again_each_change_the_page() {
        assert!(reading("on", grants("7"), false).changes(None, &None));
        assert!(reading("off", grants("7"), false).changes(Some("on"), &grants("7")));
        assert!(reading("on", grants("8"), false).changes(Some("on"), &grants("7")));
        assert!(reading("on", None, false).changes(Some("on"), &grants("7")));
        assert!(reading("on", grants("7"), true).changes(Some("on"), &grants("7")));
    }
}
