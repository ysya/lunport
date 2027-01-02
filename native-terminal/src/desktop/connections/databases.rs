//! Saved databases and the selected connection share the library window. Cloud SQL local ports use the
//! same port panel as the Workspace. The editor opens above both panes.
use crate::i18n::{message, tr};
use super::{Connections, DismissEditor, Open, Page, Windows};
use crate::{
    ui,
    workspace::{
        DatabaseClosed, DatabaseEditor, DatabaseSaved, PortAction, PortsDocument, RdsDraft, RouteHost, Source,
        create_tunnel, has_password, kind_label, shown, tls_description, tls_label,
    },
};
use gpui::{
    AnyElement, App, ClipboardItem, Context, Div, ElementId, Entity, Focusable,
    FontWeight, Hsla, PromptLevel, SharedString, Subscription, WeakEntity, Window, div,
    prelude::*, px, relative, rems,
};
use gpui_component::{
    ActiveTheme, Disableable,
    button::ButtonVariants,
    input::{InputEvent, InputState},
};
use crate::settings::access;
use lunport_service::desktop_core::{
    DesktopCore,
    cloud::GoogleIdentity,
    earlier_connections::{EarlierConnectionsStatus, earlier_connections_notice},
    database_editor::{
        DatabaseKind, DatabaseNetwork, EditableDatabase, LoginChange, PasswordState,
        SavedDatabase, ServerTarget, TlsMode,
    },
    sql::ports::{DatabaseEnvironment, DatabaseLive, DatabasePhase, DatabaseStep, DatabaseView},
    tunnels::{ForwardKind, ForwardSpec, TunnelRule},
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::runtime::Handle;

#[path = "databases/grants.rs"]
mod grants;

/// The share of the table's width its Database and Connection columns take; the actions have the rest.
const DATABASE: f32 = 0.40;
const CONNECTION: f32 = 0.25;
/// Leave room for the database list and the connection fields at the current text size.
const LIST_MIN: f32 = 22.;
const DETAILS_MIN: f32 = 27.;

fn split_fits(content: gpui::Pixels, rem: gpui::Pixels) -> bool {
    content >= rem * (LIST_MIN + DETAILS_MIN)
}
/// Under a minute left, the write lock says when writes lock again.
const LOCKING_SOON_SECONDS: u64 = 60;
const HOST_UNAVAILABLE: &str = "Host unavailable";
/// What the page says of a database whose kind Lunport cannot open: a MySQL server or a SQLite file a later version saved.
const UNSUPPORTED_KIND: &str = "Lunport cannot open this kind of database yet.";

/// Whether the page can open the database: a Cloud SQL instance or a PostgreSQL server. Any other kind is listed, and can only be
/// deleted.
fn supported(kind: DatabaseKind) -> bool {
    matches!(kind, DatabaseKind::CloudSql | DatabaseKind::Postgres)
}

pub(super) struct DatabasesPage {
    connections: WeakEntity<Connections>,
    core: Option<(Arc<DesktopCore>, Handle)>,
    search: Entity<InputState>,
    /// The port panel the list is read from and the ports are run through. A library read through another program has none.
    ports: Option<Entity<PortsDocument>>,
    /// The database whose details are shown.
    selected: Option<String>,
    /// Management actions are separate from the connection and its credentials.
    managing: bool,
    /// The first click may move the row or replace it with the details on a narrow screen.
    clicked_row: Option<String>,
    read: Option<Selection>,
    drawer: Option<Drawer>,
    /// A change the page makes itself is under way: a delete, a forgotten password, or a saved database being read for its editor.
    busy: bool,
    error: Option<String>,
    /// What the details say of what was last copied from them.
    notice: Option<String>,
    /// The grants of the shown database, read again every minute by `grant_reads`.
    grants: Option<grants::GrantRead>,
    grant_reads: gpui::Task<()>,
    #[cfg(debug_assertions)]
    preview: Preview,
    _subscriptions: Vec<Subscription>,
}

/// What the interface preview asks of the page beyond what the library holds.
#[cfg(debug_assertions)]
#[derive(Default)]
struct Preview {
    /// The page as it is before anything is saved.
    empty: bool,
    /// The state the editor shows once it has opened.
    editor: Option<&'static str>,
    /// A MySQL server a later version saved, listed after the library's databases.
    unsupported: bool,
    /// Synthetic grant states in place of what Google would answer.
    grants: bool,
    /// Connections of an earlier version waiting for this device to sync.
    earlier: bool,
}

/// The id of the MySQL server the preview lists beside the library's databases.
#[cfg(debug_assertions)]
const PREVIEW_MYSQL: &str = "00000000000000d4";

/// A MySQL server a later version saved, which the preview lists to show a kind Lunport cannot open.
#[cfg(debug_assertions)]
fn preview_mysql() -> DatabaseView {
    use lunport_service::desktop_core::database_editor::new_database;
    let mut database = new_database(DatabaseKind::Mysql);
    database.id = PREVIEW_MYSQL.into();
    database.name = "Inventory".into();
    database.default_database = "inventory".into();
    if let Some(server) = &mut database.server {
        server.host = "mysql.example.com".into();
        server.user = "app".into();
    }
    DatabaseView {
        environment: DatabaseEnvironment::Dev,
        database,
        live: DatabaseLive::default(),
        synced: false,
        blocked: false,
        removed: false,
        changed: false,
    }
}

/// The editor in the drawer, and what follows its saving and closing.
struct Drawer {
    editor: Entity<DatabaseEditor>,
    _events: [Subscription; 2],
}

/// What the details read of the shown database beyond its row: the saved record that editing and deleting it start from with the
/// password this device holds for it, and whether AI access is on with what it allows.
struct Selection {
    id: String,
    editable: Option<Result<(EditableDatabase, PasswordState), String>>,
    ai: Option<Result<access::Reading, String>>,
    profile: Option<String>,
}

/// What the page reads of the library window: whether the library can be changed, and the names of its hosts and Groups.
#[derive(Default)]
struct Library {
    editable: bool,
    /// Each host's id with its alias and the Group it is in.
    hosts: Vec<(String, String, Option<String>)>,
    /// Each Group's id with its name and the Group it is in.
    groups: Vec<(String, String, Option<String>)>,
    /// The databases the Workspace can open a console for, by id.
    consoles: Vec<(String, bool)>,
    /// The databases a library read through another program names.
    catalog: Vec<crate::databases::Database>,
}

impl Library {
    fn read(connections: &WeakEntity<Connections>, cx: &App) -> Self {
        let Some(connections) = connections.upgrade() else {
            return Self::default();
        };
        let Some(entries) = connections.read(cx).entries.as_ref() else {
            return Self::default();
        };
        let groups = entries.snapshot.as_ref().map_or_else(Vec::new, |snapshot| {
            snapshot
                .groups
                .entries
                .iter()
                .map(|group| {
                    (
                        group.group.id.clone(),
                        group.group.payload.name.clone(),
                        group.group.payload.parent_id.clone(),
                    )
                })
                .collect()
        });
        Self {
            editable: entries.editable,
            hosts: entries
                .hosts
                .iter()
                .map(|host| (host.id.clone(), host.name.clone(), host.group.clone()))
                .collect(),
            groups,
            consoles: entries
                .catalog
                .databases
                .iter()
                .map(|database| (database.id.clone(), database.supports_console))
                .collect(),
            catalog: entries.catalog.databases.clone(),
        }
    }

    fn alias(&self, id: &str) -> Option<&str> {
        self.hosts
            .iter()
            .find(|host| host.0 == id)
            .map(|host| host.1.as_str())
    }

    /// Whether the Workspace opens a console for the database; one the catalog has not listed yet is offered.
    fn console(&self, id: &str) -> bool {
        self.consoles
            .iter()
            .find(|database| database.0 == id)
            .is_none_or(|database| database.1)
    }

    /// The Groups the host `id` is in, innermost first, each by its id and name.
    fn groups_of(&self, id: &str) -> Vec<(&str, &str)> {
        let mut next = self
            .hosts
            .iter()
            .find(|host| host.0 == id)
            .and_then(|host| host.2.as_deref());
        let mut found = Vec::new();
        while let Some(group) = next.and_then(|id| self.groups.iter().find(|group| group.0 == id)) {
            // A damaged chain ends where it would repeat.
            if found.len() > self.groups.len() {
                break;
            }
            found.push((group.0.as_str(), group.1.as_str()));
            next = group.2.as_deref();
        }
        found
    }
}

impl DatabasesPage {
    pub(super) fn new(
        connections: WeakEntity<Connections>,
        source: &Source,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let search =
            cx.new(|cx| crate::i18n::input("Search databases…", window, cx));
        let mut subscriptions = vec![cx.subscribe(&search, |_, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        })];
        let (core, ports) = match source {
            Source::Owned { core, runtime } => {
                let ports = cx.new(|cx| PortsDocument::for_page(core.clone(), cx));
                subscriptions.push(cx.observe(&ports, |page: &mut Self, ports, cx| {
                    if let Some(drawer) = &page.drawer {
                        drawer.editor.update(cx, |editor, cx| {
                            let ports = ports.read(cx);
                            editor.set_library(ports.connected(), ports.views().and_then(|rows| rows.as_deref().ok()));
                            cx.notify();
                        });
                    }
                    cx.notify();
                }));
                (Some((core.clone(), runtime.clone())), Some(ports))
            }
            _ => (None, None),
        };
        Self {
            connections,
            core,
            search,
            ports,
            selected: None,
            managing: false,
            clicked_row: None,
            read: None,
            drawer: None,
            busy: false,
            error: None,
            notice: None,
            grants: None,
            grant_reads: gpui::Task::ready(()),
            #[cfg(debug_assertions)]
            preview: Preview::default(),
            _subscriptions: subscriptions,
        }
    }

    /// Whether a change the page started is still under way.
    pub(super) fn saving(&self, cx: &App) -> bool {
        self.busy
            || self.ports.as_ref().is_some_and(|ports| ports.read(cx).busy())
            || self
                .drawer
                .as_ref()
                .is_some_and(|drawer| drawer.editor.read(cx).saving())
    }

    /// Whether the editor in the drawer holds changes that are not saved.
    pub(super) fn unsaved(&self, cx: &App) -> bool {
        self.drawer
            .as_ref()
            .is_some_and(|drawer| drawer.editor.read(cx).dirty(cx))
    }

    /// Shows the details of the database `id`, or closes them, and reads what they show beyond the row.
    fn select(&mut self, id: Option<String>, cx: &mut Context<Self>) {
        self.notice = None;
        if let Some(ports) = &self.ports {
            ports.update(cx, |ports, _| {
                ports.set_focus(id.clone());
                ports.clear_notice();
            });
        }
        if self.selected != id {
            self.clicked_row = None;
            self.managing = false;
        }
        self.selected = id.clone();
        self.read = None;
        self.read_grants(id.clone(), cx);
        if let (Some(id), Some((core, _))) = (id, &self.core) {
            self.read = Some(Selection {
                id: id.clone(),
                editable: None,
                ai: None,
                profile: None,
            });
            let core = core.clone();
            let job = cx.background_executor().spawn(async move {
                let editable = core.open_database_editor(&id);
                let profile = editable.as_ref().ok().and_then(|(row, _)| {
                    let target = row.database.rds().filter(|target| target.needs_profile())?;
                    let server = row.database.server.as_ref()?;
                    if crate::workspace::SsmDraft::previewing() { return Some("default".into()); }
                    lunport_service::aws::bound_rds_profile(&target.account_id, &target.region, &server.host, server.port).ok()
                });
                let ai = access::Reading::take(&core);
                (id, editable, ai, profile)
            });
            cx.spawn(async move |page, cx| {
                let (id, editable, ai, profile) = job.await;
                let _ = page.update(cx, |page, cx| {
                    if let Some(read) = page.read.as_mut().filter(|read| read.id == id) {
                        read.editable = Some(editable);
                        read.ai = Some(ai);
                        read.profile = profile;
                        cx.notify();
                    }
                });
            })
            .detach();
        }
        cx.notify();
    }

    /// Opens the editor of the database `id`, or of a new database, in the drawer. `hosts` are the library's hosts by id and alias.
    pub(super) fn edit(
        &mut self,
        id: Option<String>,
        hosts: Vec<RouteHost>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.edit_with_inventory(id, hosts, None, window, cx);
    }

    fn edit_with_inventory(
        &mut self,
        id: Option<String>,
        hosts: Vec<RouteHost>,
        inventory: Option<RdsDraft>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((core, runtime)) = self.core.clone() else {
            return;
        };
        // An editor that is saving keeps the drawer until it has finished.
        if self.busy
            || self
                .drawer
                .as_ref()
                .is_some_and(|drawer| drawer.editor.read(cx).saving())
        {
            return;
        }
        let Some(id) = id else {
            return self.open_editor(core, runtime, None, hosts, inventory, window, cx);
        };
        self.busy = true;
        self.error = None;
        let reading = core.clone();
        let job = cx
            .background_executor()
            .spawn(async move { reading.open_database_editor(&id) });
        cx.spawn_in(window, async move |page, cx| {
            let result = job.await;
            let _ = page.update_in(cx, |page, window, cx| {
                page.busy = false;
                match result {
                    Ok(initial) => page.open_editor(
                        core,
                        runtime,
                        Some(initial),
                        hosts,
                        inventory,
                        window,
                        cx,
                    ),
                    Err(error) => page.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn import_rds(&mut self, draft: RdsDraft, hosts: Vec<RouteHost>, window: &mut Window, cx: &mut Context<Self>) {
        if self.drawer.is_some() || self.busy { return; }
        self.edit(None, hosts, window, cx);
        if let Some(drawer) = &self.drawer {
            drawer.editor.update(cx, |editor, cx| editor.import_rds(draft, window, cx));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_editor(
        &mut self,
        core: Arc<DesktopCore>,
        runtime: Handle,
        initial: Option<(EditableDatabase, PasswordState)>,
        hosts: Vec<RouteHost>,
        inventory: Option<RdsDraft>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let editor = cx.new(|cx| {
            let mut editor = DatabaseEditor::new(core, runtime, initial, hosts, window, cx);
            if let Some(ports) = &self.ports {
                let ports = ports.read(cx);
                editor.set_library(ports.connected(), ports.views().and_then(|rows| rows.as_deref().ok()));
            }
            if let Some(inventory) = inventory {
                editor.apply_rds_inventory(inventory);
            }
            editor
        });
        let events = [
            cx.subscribe_in(&editor, window, |page, _, saved: &DatabaseSaved, window, cx| {
                page.close_drawer(window, cx);
                page.search
                    .update(cx, |input, cx| input.set_value("", window, cx));
                page.error = saved.lost.clone();
                page.select(Some(saved.id.clone()), cx);
            }),
            cx.subscribe_in(&editor, window, |page, _, closed: &DatabaseClosed, window, cx| {
                page.close_drawer(window, cx);
                if closed.create_iap_host {
                    page.launch(Open::NewIapHost, window, cx);
                }
            }),
        ];
        #[cfg(debug_assertions)]
        if let Some(state) = self.preview.editor.take() {
            editor.update(cx, |editor, cx| editor.preview(state, window, cx));
        }
        editor.read(cx).focus_handle(cx).focus(window);
        self.drawer = Some(Drawer {
            editor,
            _events: events,
        });
        cx.notify();
    }

    fn close_drawer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.drawer = None;
        self.search.update(cx, |input, cx| input.focus(window, cx));
        cx.notify();
    }

    /// Opens `action` as the library window opens it: a database's console in the Workspace, and a database's editor back on this
    /// page. The window takes it once the page has finished with the press.
    fn launch(&self, action: Open, window: &mut Window, cx: &mut App) {
        let connections = self.connections.clone();
        window.defer(cx, move |window, cx| {
            if let Some(connections) = connections.upgrade() {
                connections.update(cx, |connections, cx| connections.launch(action, window, cx));
            }
        });
    }

    fn port(&mut self, action: PortAction, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.notice = None;
        if let Some(ports) = &self.ports {
            ports.update(cx, |ports, cx| ports.act(action, id, window, cx));
        }
    }

    /// The saved record of the shown database, once it was read.
    fn editable(&self, id: &str) -> Option<&(EditableDatabase, PasswordState)> {
        self.read
            .as_ref()
            .filter(|read| read.id == id)
            .and_then(|read| read.editable.as_ref())
            .and_then(|read| read.as_ref().ok())
    }

    fn confirm_delete(&mut self, view: &DatabaseView, window: &mut Window, cx: &mut Context<Self>) {
        let (Some((core, _)), Some((editable, _))) =
            (self.core.clone(), self.editable(&view.database.id).cloned())
        else {
            return;
        };
        let (title, detail) = crate::databases::delete_database_question(
            &shown(&view.database.name),
            view.synced,
            view.database.is_cloud_sql(),
        );
        let answer = window.prompt(PromptLevel::Warning, &title, Some(detail), &[tr("Cancel"), tr("Delete database")], cx);
        cx.spawn_in(window, async move |page, cx| {
            if answer.await.ok() != Some(1) {
                return;
            }
            let _ = page.update(cx, |page, cx| {
                page.busy = true;
                page.error = None;
                cx.notify();
            });
            let result = cx
                .background_executor()
                .spawn(async move { core.remove_database(&editable) })
                .await;
            let _ = page.update(cx, |page, cx| {
                page.busy = false;
                match result {
                    Ok(()) => page.select(None, cx),
                    Err(error) => page.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn confirm_forget(&mut self, view: &DatabaseView, window: &mut Window, cx: &mut Context<Self>) {
        let (Some((core, _)), Some((editable, _))) =
            (self.core.clone(), self.editable(&view.database.id).cloned())
        else {
            return;
        };
        let (title, detail) = crate::databases::forget_password_question(&shown(&view.database.name), view.synced);
        let answer = window.prompt(PromptLevel::Warning, &title, Some(detail), &[tr("Cancel"), tr("Forget password")], cx);
        let id = view.database.id.clone();
        cx.spawn_in(window, async move |page, cx| {
            if answer.await.ok() != Some(1) {
                return;
            }
            let _ = page.update(cx, |page, cx| {
                page.busy = true;
                page.error = None;
                cx.notify();
            });
            let result = cx
                .background_executor()
                .spawn(async move { core.change_database_login(&editable, LoginChange::Forget) })
                .await;
            let _ = page.update(cx, |page, cx| {
                page.busy = false;
                match result {
                    // The details read the password state again.
                    Ok(()) => page.select(Some(id), cx),
                    Err(error) => page.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn copy_server_url(&mut self, database: &SavedDatabase, cx: &mut Context<Self>) {
        if database.rds().is_none() && let Some(url) = server_url(database) {
            cx.write_to_clipboard(ClipboardItem::new_string(url));
            self.notice = Some(tr("URL copied.").into());
            cx.notify();
        }
    }

    /// The editor in the state the interface preview names: `new`, `postgres`, `cloud` or `error` for a new database, `edit`,
    /// `edit-cloud`, `edit-grant` or `tested` for a saved one.
    #[cfg(debug_assertions)]
    fn preview(&mut self, state: &str, hosts: Vec<RouteHost>, window: &mut Window, cx: &mut Context<Self>) {
        const ORDERS: &str = "00000000000000d1";
        const STAGING: &str = "00000000000000d2";
        const WAREHOUSE: &str = "00000000000000d3";
        match state {
            "databases-empty" => self.preview.empty = true,
            "databases-earlier" => self.preview.earlier = true,
            "database-unsupported" => {
                self.preview.unsupported = true;
                self.select(Some(PREVIEW_MYSQL.into()), cx);
            }
            "database" | "database-management" => {
                self.select(Some(ORDERS.into()), cx);
                self.managing = state == "database-management";
            }
            "database-server" => self.select(Some(WAREHOUSE.into()), cx),
            "database-grant" | "database-server-grant" => {
                self.preview.grants = true;
                let id = if state == "database-grant" { ORDERS } else { WAREHOUSE };
                self.select(Some(id.into()), cx);
            }
            "database-create-tunnel" => {
                self.select(Some(WAREHOUSE.into()), cx);
                // The port panel reads the databases after the page opens; Create tunnel… is pressed once Warehouse is listed.
                cx.spawn_in(window, async move |page, cx| {
                    for _ in 0..1200 {
                        cx.background_executor()
                            .timer(std::time::Duration::from_millis(25))
                            .await;
                        let pressed = page.update_in(cx, |page, window, cx| {
                            let Some(Ok(views)) = page.views(cx) else {
                                return false;
                            };
                            let warehouse = views.into_iter().find(|view| view.database.id == WAREHOUSE);
                            if let Some(draft) = warehouse.and_then(|view| tunnel_draft(&view.database)) {
                                page.create_tunnel(draft, window, cx);
                            }
                            true
                        });
                        if pressed.unwrap_or(true) {
                            break;
                        }
                    }
                })
                .detach();
            }
            "new-database" => self.edit(None, hosts, window, cx),
            "new-database-rds" => self.import_rds(super::aws::preview_rds(), hosts, window, cx),
            "new-database-postgres" | "new-database-cloud" | "new-database-error" => {
                self.preview.editor = Some(match state {
                    "new-database-postgres" => "postgres",
                    "new-database-cloud" => "cloud",
                    _ => "error",
                });
                self.edit(None, hosts, window, cx);
            }
            "database-edit" => self.edit(Some(STAGING.into()), hosts, window, cx),
            "database-edit-cloud" => self.edit(Some(ORDERS.into()), hosts, window, cx),
            "database-edit-route" => {
                self.preview.editor = Some("route");
                let hosts = vec![RouteHost::preview()];
                self.edit(Some(ORDERS.into()), hosts, window, cx);
            }
            "database-edit-grant" => {
                self.preview.editor = Some("grant");
                self.edit(Some(ORDERS.into()), hosts, window, cx);
            }
            "database-edit-tested" => {
                self.preview.editor = Some("tested");
                self.edit(Some(STAGING.into()), hosts, window, cx);
            }
            _ => {}
        }
        cx.notify();
    }
}

impl Connections {
    fn database_editor_hosts(&self) -> Vec<RouteHost> {
        let Some(entries) = &self.entries else { return Vec::new() };
        let Some(snapshot) = &entries.snapshot else { return Vec::new() };
        let profiles = entries.hosts.iter().filter_map(|host| match &host.cloud {
            Some(super::CloudRoute::Ssm { profile: Some(profile), .. }) => {
                Some((host.id.as_str(), profile.as_str()))
            }
            _ => None,
        }).collect();
        RouteHost::from_library(snapshot, &profiles)
    }

    /// Shows the Tunnels page with the editor of a new rule holding `draft`, as a database's Create tunnel… asks.
    fn create_tunnel(&mut self, draft: TunnelRule, window: &mut Window, cx: &mut Context<Self>) {
        self.show(Page::Tunnels, window, cx);
        if let Some(page) = self.pages.get(&Page::Tunnels) {
            create_tunnel(&page.view, draft, window, cx);
        }
    }

    /// Opens on the Databases page what `action` asks for there: a new or a saved database's editor, or the ports, which the page
    /// runs. Gives back an action that is not for the page.
    pub(super) fn database_action(
        &mut self,
        action: Open,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Open> {
        if !matches!(action, Open::NewDatabase | Open::EditDatabase(_) | Open::NewRds(_) | Open::EditRds(_, _))
            || !matches!(cx.global::<Windows>().source, Source::Owned { .. })
        {
            return Some(action);
        }
        if !self.entries.as_ref().is_some_and(|entries| entries.editable) {
            return Some(action);
        }
        self.show(Page::Databases, window, cx);
        let hosts = self.database_editor_hosts();
        if let Some(page) = self.databases.clone() {
            page.update(cx, |page, cx| match action {
                Open::NewDatabase => page.edit(None, hosts, window, cx),
                Open::NewRds(draft) => page.import_rds(*draft, hosts, window, cx),
                Open::EditDatabase(id) => page.edit(Some(id), hosts, window, cx),
                Open::EditRds(id, inventory) => page.edit_with_inventory(Some(id), hosts, Some(*inventory), window, cx),
                _ => {}
            });
        }
        None
    }
}

/// The Databases page in the state `document` names, once the library has been read; false for a document of another page.
#[cfg(debug_assertions)]
pub(super) fn preview(document: &str, cx: &mut App) -> bool {
    const DOCUMENTS: [&str; 21] = [
        "databases",
        "databases-empty",
        "databases-earlier",
        "database-unsupported",
        "database",
        "database-management",
        "database-server",
        "database-grant",
        "database-server-grant",
        "database-create-tunnel",
        "ports",
        "new-database",
        "new-database-postgres",
        "new-database-rds",
        "new-database-cloud",
        "new-database-error",
        "database-edit",
        "database-edit-cloud",
        "database-edit-route",
        "database-edit-tested",
        "database-edit-grant",
    ];
    if !DOCUMENTS.contains(&document) {
        return false;
    }
    let state = document.to_owned();
    cx.spawn(async move |cx| {
        // The preview waits for the library however long it takes to be read.
        loop {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(25))
                .await;
            let shown = cx.update(|cx| {
                let Some((handle, view)) = cx.global::<Windows>().connections.clone() else {
                    return false;
                };
                let Some(view) = view.upgrade() else {
                    return false;
                };
                if view.read(cx).entries.is_none() {
                    return false;
                }
                let _ = handle.update(cx, |_, window, cx| {
                    let hosts = view.read(cx).database_editor_hosts();
                    let page = view.update(cx, |connections, cx| {
                        connections.show(Page::Databases, window, cx);
                        connections.databases.clone()
                    });
                    if let Some(page) = page {
                        page.update(cx, |page, cx| page.preview(&state, hosts, window, cx));
                    }
                });
                true
            });
            if shown.unwrap_or(true) {
                break;
            }
        }
    })
    .detach();
    true
}

/// Whether the database's port is starting, running or stopping on this computer: it is not changed then.
fn active(live: &DatabaseLive) -> bool {
    matches!(
        live.phase,
        DatabasePhase::Starting | DatabasePhase::Running | DatabasePhase::Stopping
    )
}

/// The host the database is reached through, by id.
/// The rule Create tunnel… opens the tunnel editor with: named after the database, through the host the database is reached
/// through, listening on 127.0.0.1 on whatever port is free, to the server's host and port as that host reaches them. None for a
/// server reached directly.
fn tunnel_draft(database: &SavedDatabase) -> Option<TunnelRule> {
    let (host, server) = (route_host(database)?, database.server.as_ref()?);
    Some(TunnelRule {
        id: String::new(),
        name: database.name.clone(),
        host_id: host.to_owned(),
        forward: ForwardSpec {
            kind: ForwardKind::Local,
            bind_address: "127.0.0.1".into(),
            port: 0,
            target_host: server.host.clone(),
            target_port: server.port,
        },
    })
}

fn route_host(database: &SavedDatabase) -> Option<&str> {
    (database.network == DatabaseNetwork::Private)
        .then_some(database.via_host.as_deref())
        .flatten()
}

/// The host as a URL names it: an IPv6 address in brackets.
fn url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn server_address(server: &ServerTarget) -> String {
    format!("{}:{}", url_host(&server.host), server.port)
}

/// Where the database comes from, as its row names it: `user@host:port · database` for a server, the file for SQLite,
/// `PostgreSQL · project · region · instance` for Cloud SQL, and ` · via alias` after it for one reached through a known host.
fn route_line(database: &SavedDatabase, alias: Option<&str>) -> String {
    let place = match (&database.file, &database.server) {
        (Some(file), _) => file.path.clone(),
        (None, Some(server)) => format!(
            "{}@{} · {}",
            server.user,
            server_address(server),
            database.default_database
        ),
        (None, None) => format!(
            "PostgreSQL · {} · {} · {}",
            database.project, database.region, database.instance
        ),
    };
    if let Some(instance) = database.rds().and_then(|target| target.ssm_instance.as_deref()) {
        return format!("{place} · AWS SSM · {instance}");
    }
    match (route_host(database), alias) {
        (Some(_), Some(alias)) => message("{0} · via {1}", &[&place, &alias]),
        _ => place,
    }
}

/// Percent-encodes `text` as a URL's user or path segment, leaving what JavaScript's `encodeURIComponent` leaves.
fn encode(text: &str) -> String {
    let mut encoded = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// The address apps connect to a PostgreSQL server with, which never holds a password: `postgresql://user@host:port/database`,
/// with `?sslmode=` after it when the encryption is not libpq's default.
fn server_url(database: &SavedDatabase) -> Option<String> {
    let server = database
        .server
        .as_ref()
        .filter(|_| database.kind() == DatabaseKind::Postgres)?;
    let url = format!(
        "postgresql://{}@{}/{}",
        encode(&server.user),
        server_address(server),
        encode(&database.default_database)
    );
    let mode = match server.tls {
        TlsMode::Prefer => return Some(url),
        TlsMode::Disable => "disable",
        TlsMode::Require => "require",
        TlsMode::VerifyCa => "verify-ca",
        TlsMode::VerifyFull => "verify-full",
    };
    Some(format!("{url}?sslmode={mode}"))
}

/// Search both the database label and the connection values displayed in its details.
fn search_text(view: &DatabaseView) -> String {
    let database = &view.database;
    let aws = database.rds().map(|rds| format!("Amazon RDS {} {} {} {}", rds.account_id, rds.region,
        if rds.iam { "IAM" } else { "Password" }, rds.ssm_instance.as_deref().unwrap_or_default())).unwrap_or_default();
    format!(
        "{aws} {} {} {} {} {} {} {} {} {} {}",
        database.default_database,
        database.account.as_deref().unwrap_or_default(),
        database.profile.as_deref().unwrap_or_default(),
        database.server.as_ref().map_or("", |server| server.user.as_str()),
        database.name,
        kind_label(database.kind()),
        database.server.as_ref().map_or("", |server| server.host.as_str()),
        database.project,
        database.region,
        database.instance
    )
    .to_lowercase()
}

fn connections_line(count: u32) -> String {
    message(if count == 1 { "{0} active connection" } else { "{0} active connections" }, &[&count])
}

fn step_sentence(step: DatabaseStep, alias: Option<&str>) -> String {
    match step {
        DatabaseStep::Grant => tr("Requesting grant…").into(),
        DatabaseStep::Connect => match alias {
            Some(alias) => message("Connecting through {0}…", &[&alias]),
            None => tr("Connecting through the host…").into(),
        },
        DatabaseStep::Certificate => tr("Getting the Cloud SQL certificate…").into(),
    }
}

fn phase_label(phase: DatabasePhase) -> &'static str {
    match phase {
        DatabasePhase::Stopped => tr("Stopped"),
        DatabasePhase::Starting => tr("Starting"),
        DatabasePhase::Running => tr("Running"),
        DatabasePhase::Stopping => tr("Stopping"),
        DatabasePhase::Error => tr("Failed"),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

/// The seconds left of the writable window, rounded up; none while writes are locked or once the window has ended.
fn writable_seconds(until_ms: Option<u64>) -> Option<u64> {
    let now = now_ms();
    until_ms
        .filter(|until| *until > now)
        .map(|until| (until - now).div_ceil(1000))
}

/// The time left of the writable window as `mm:ss`.
fn writable_left(until_ms: Option<u64>) -> Option<String> {
    writable_seconds(until_ms).map(|seconds| format!("{:02}:{:02}", seconds / 60, seconds % 60))
}

fn password_line(state: PasswordState, syncs: bool) -> &'static str {
    match state {
        PasswordState::Saved if syncs => tr("A password is saved. It syncs to your devices."),
        PasswordState::Saved => tr("A password is saved in the keychain."),
        PasswordState::Remembered => tr("Remembered until Lunport quits."),
        PasswordState::None => tr("No password is saved. Lunport asks when you connect."),
        PasswordState::Stale => {
            tr("The saved password belongs to earlier settings of this database. Lunport asks when you connect.")
        }
        PasswordState::Refused => tr("The saved password was refused. Lunport asks when you connect."),
        PasswordState::Conflict => {
            tr("This password was changed on two devices. Choose which to keep in Sync.")
        }
        PasswordState::Locked => tr("Unlock your library to use the saved password."),
    }
}

/// How far a start got along a part of the way to a Cloud SQL instance.
#[derive(Clone, Copy, PartialEq)]
enum PartState {
    Idle,
    Active,
    Done,
    Failed,
}

/// The way to a Cloud SQL instance part by part, as its card draws it: Lunport, the host it is reached through, the instance's
/// address once a start fetched it, and Cloud SQL. A running database has gone the whole way; a starting one is at its step's part,
/// and one that failed failed there.
fn route_parts(database: &SavedDatabase, live: &DatabaseLive, alias: Option<&str>, iap: bool) -> Vec<(String, PartState)> {
    let step_at = |step: DatabaseStep| match step {
        DatabaseStep::Grant => 0,
        DatabaseStep::Connect => 1,
        DatabaseStep::Certificate => 3,
    };
    let through = route_host(database).is_some();
    let mut parts = vec![("Lunport".to_owned(), 0)];
    if through && iap {
        parts.push(("IAP".to_owned(), 1));
    }
    if through {
        parts.push((alias.unwrap_or(tr(HOST_UNAVAILABLE)).to_owned(), 1));
    }
    if let Some(rds) = database.rds() {
        if let Some(instance) = &rds.ssm_instance {
            parts.push((format!("AWS SSM · {instance}"), 1));
        }
        if let Some(server) = &database.server {
            parts.push((server_address(server), 2));
        }
        parts.push(("Amazon RDS · TLS".to_owned(), 3));
    } else {
        parts.push((
            live.address.clone().unwrap_or_else(|| {
                if through { tr("Private IP") } else { tr("Public IP") }.to_owned()
            }),
            2,
        ));
        parts.push((tr("Cloud SQL (TLS, IAM)").to_owned(), 3));
    }
    let state = |at: u8| match (live.phase, live.step) {
        (DatabasePhase::Running, _) => PartState::Done,
        (DatabasePhase::Starting, Some(step)) => match at.cmp(&step_at(step)) {
            std::cmp::Ordering::Less => PartState::Done,
            std::cmp::Ordering::Equal => PartState::Active,
            std::cmp::Ordering::Greater => PartState::Idle,
        },
        (DatabasePhase::Error, step) => match at.cmp(&step_at(step.unwrap_or(DatabaseStep::Grant))) {
            std::cmp::Ordering::Less => PartState::Done,
            std::cmp::Ordering::Equal => PartState::Failed,
            std::cmp::Ordering::Greater => PartState::Idle,
        },
        _ => PartState::Idle,
    };
    parts
        .into_iter()
        .map(|(label, at)| (label, state(at)))
        .collect()
}

/// What a database is used for, as a badge next to its name: PROD stands out as a solid badge, STAGING in a warning tint, DEV
/// stays quiet.
pub(crate) fn environment_badge(environment: DatabaseEnvironment, cx: &App) -> Div {
    let theme = cx.theme();
    let (label, ground, text, line) = match environment {
        DatabaseEnvironment::Prod => ("PROD", theme.danger, theme.background, gpui::transparent_black()),
        DatabaseEnvironment::Staging => (
            "STAGING",
            ui::mix(theme.warning, gpui::transparent_black(), 0.1),
            theme.warning,
            ui::mix(theme.warning, gpui::transparent_black(), 0.3),
        ),
        DatabaseEnvironment::Dev => ("DEV", theme.muted, theme.muted_foreground, gpui::transparent_black()),
    };
    ui::badge(label, ui::Tone::Outline, cx)
        .bg(ground)
        .border_color(line)
        .text_color(text)
        .font_weight(FontWeight::SEMIBOLD)
}

/// What kind of database it is, as a quiet badge after its environment.
fn kind_badge(kind: DatabaseKind, cx: &App) -> Div {
    ui::badge(kind_label(kind), ui::Tone::Outline, cx)
        .font_weight(FontWeight::NORMAL)
        .text_color(cx.theme().muted_foreground)
}

/// A small line under a row's first line, in `color`.
fn line(text: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .mt(rems(0.25))
        .text_size(rems(0.75))
        .line_height(relative(1.35))
        .text_color(color)
        .child(text.into())
}

/// A labelled part of a details box.
fn group(label: &'static str, cx: &App) -> Div {
    div().flex().flex_col().gap(rems(0.375)).child(
        div()
            .text_size(rems(0.75))
            .font_weight(FontWeight::MEDIUM)
            .text_color(cx.theme().muted_foreground)
            .child(label),
    )
}

/// The box a details pane holds a database's connection in.
fn details_box(cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .flex_none()
        .flex()
        .flex_col()
        .gap(rems(0.8))
        .p(rems(0.875))
        .border_1()
        .border_color(theme.border)
        .rounded(rems(0.5))
        .bg(ui::mix(theme.muted, gpui::transparent_black(), 0.3))
}

/// Use the full line for a URL. Its copy actions wrap independently below it.
fn code(text: impl Into<SharedString>, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .w_full()
        .min_w_0()
        .px(rems(0.625))
        .py(rems(0.375))
        .border_1()
        .border_color(theme.border)
        .rounded(rems(0.375))
        .bg(theme.background)
        .font_family(ui::mono(cx))
        .text_size(rems(0.75))
        .line_height(relative(1.5))
        .child(text.into())
}

impl DatabasesPage {
    fn library(&self, cx: &App) -> Library {
        Library::read(&self.connections, cx)
    }

    /// The databases the page lists, every one of them, or why they could not be read; none while they are read.
    fn views(&self, cx: &App) -> Option<Result<Vec<DatabaseView>, String>> {
        let views = self.ports.as_ref()?.read(cx).views()?.clone();
        #[cfg(debug_assertions)]
        if self.preview.empty {
            return Some(views.map(|_| Vec::new()));
        }
        #[cfg(debug_assertions)]
        if self.preview.unsupported {
            return Some(views.map(|mut views| {
                views.push(preview_mysql());
                views
            }));
        }
        Some(views)
    }

    fn header(&self, count: Option<usize>, compact: bool, library: &Library, cx: &mut Context<Self>) -> Div {
        let actions = self.core.is_some().then(|| {
            div().flex().flex_wrap().gap(rems(0.5)).when(!compact, |actions| actions.child(
                ui::button("browse-rds", Some("cloud"), tr("Browse RDS"))
                    .outline().disabled(self.busy)
                    .on_click(cx.listener(|page, _, window, cx| page.launch(Open::BrowseRds, window, cx))),
            )).child(
                ui::button("new-database", Some("plus"), tr("New database"))
                    .primary()
                    .disabled(self.busy || !library.editable)
                    .on_click(cx.listener(|page, _, window, cx| {
                        page.launch(Open::NewDatabase, window, cx)
                    })),
            )
        });
        ui::page_header(
            tr("Databases"),
            count,
            (!compact).then(|| {
                tr("Databases you open in Lunport's console, and Cloud SQL connections Lunport signs in to for your other apps.").into()
            }),
            actions,
            cx,
        )
    }

    /// What the page says while PostgreSQL connections an earlier version kept on this device wait to be imported.
    fn earlier_notice(&self) -> Option<&'static str> {
        #[cfg(debug_assertions)]
        if self.preview.earlier {
            return earlier_connections_notice(EarlierConnectionsStatus::WaitingForSync);
        }
        let (core, _) = self.core.as_ref()?;
        earlier_connections_notice(core.earlier_connections())
    }

    fn search_row(&self, cx: &App) -> Div {
        let connected = self
            .ports
            .as_ref()
            .is_some_and(|ports| ports.read(cx).connected());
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
            .child(
                div()
                    .text_size(rems(0.75))
                    .text_color(cx.theme().muted_foreground)
                    .child(if connected {
                        tr("Databases sync · Local ports start separately on each device")
                    } else {
                        tr("Databases sync when you connect an account")
                    }),
            )
    }

    /// One saved database as a row of the table.
    #[allow(clippy::too_many_arguments)]
    fn row(
        &self,
        index: usize,
        view: &DatabaseView,
        library: &Library,
        open: bool,
        compact: bool,
        ports_busy: bool,
        last: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = cx.theme();
        let (muted, warning, danger, success, primary) = (
            theme.muted_foreground,
            theme.warning,
            theme.danger,
            theme.success,
            theme.primary,
        );
        let database = &view.database;
        let kind = database.kind();
        let id = database.id.clone();
        let alias = route_host(database).and_then(|host| library.alias(host));
        let unavailable = route_host(database).is_some() && alias.is_none();
        let element = |name: &'static str| ElementId::NamedInteger(name.into(), index as u64);
        let mut heading = div()
            .flex()
            .flex_wrap()
            .min_w_0()
            .items_center()
            .gap(rems(0.5))
            .child(
                div()
                    .min_w_0()
                    .truncate()
                    .font_weight(FontWeight::MEDIUM)
                    .child(shown(&database.name)),
            );
        if !view.removed {
            heading = heading
                .child(environment_badge(view.environment, cx))
                .child(kind_badge(kind, cx));
        }
        let unsupported = !view.removed && !supported(kind);
        let mut first = ui::cell().w(relative(if compact { 1. } else { DATABASE })).child(heading);
        if unsupported {
            first = first.child(line(tr(UNSUPPORTED_KIND), muted));
        } else if view.removed {
            first = first.child(line(
                tr("Deleted on another device. Stop this running database to remove it here."),
                warning,
            ));
        } else {
            first = first.child(line(shown(&route_line(database, alias)), muted));
            if let Some(rds) = database.rds() {
                first = first.child(line(format!("Amazon RDS · {} · {}", rds.region, if rds.iam { "IAM" } else { tr("Password") }), muted));
            } else if kind == DatabaseKind::CloudSql {
                first = first.child(line(crate::ai_request::reveal(&crate::workspace::identity_label(&database.google())), muted));
            }
            // A server's row marks the missing host with the warning sign, a Cloud SQL row in words alone.
            if unavailable && kind == DatabaseKind::CloudSql {
                first = first.child(line(tr(HOST_UNAVAILABLE), warning));
            } else if unavailable {
                first = first.child(
                    div()
                        .mt(rems(0.25))
                        .flex()
                        .items_center()
                        .gap(rems(0.25))
                        .text_size(rems(0.75))
                        .text_color(warning)
                        .child(ui::icon("triangle-alert").size(rems(0.75)))
                        .child(tr(HOST_UNAVAILABLE)),
                );
            }
            if view.changed {
                first = first.child(line(
                    tr("The database changed on another device. Stop and start it again to apply it."),
                    warning,
                ));
            }
        }
        let synced = line(
            if view.removed {
                tr("Removed elsewhere")
            } else if view.synced {
                tr("Synced database")
            } else {
                tr("On this computer")
            },
            muted,
        );
        let live = &view.live;
        let running = active(live);
        let ports = kind == DatabaseKind::CloudSql || database.rds().is_some();
        let controllable = ports && (running || database.local_port.is_some());
        let mut second = ui::cell().w(relative(CONNECTION));
        if ports {
            let port = live.port.or(database.local_port);
            let address = port.map_or(tr("Not shared").to_owned(), |port| format!("127.0.0.1:{port}"));
            let mut state = div().flex().flex_wrap().items_center().gap_x(rems(0.375));
            if controllable {
                let changing = matches!(live.phase, DatabasePhase::Starting | DatabasePhase::Stopping);
                state = state
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(rems(0.375))
                            .child(if changing {
                                ui::icon("loader-circle").size(rems(0.75)).into_any_element()
                            } else {
                                ui::dot(match live.phase {
                                    DatabasePhase::Running => success,
                                    DatabasePhase::Error => danger,
                                    _ => ui::mix(muted, gpui::transparent_black(), 0.5),
                                })
                                .into_any_element()
                            })
                            .child(phase_label(live.phase)),
                    )
                    .child(
                        div()
                            .font_family(ui::mono(cx))
                            .text_size(rems(0.75))
                            .text_color(muted)
                            .child(address),
                    );
            } else {
                state = state.child(div().text_color(muted).child(address));
            }
            second = second.child(state);
            let note = match (live.phase, live.step) {
                (DatabasePhase::Running, _) => Some(connections_line(live.connections)),
                (DatabasePhase::Starting, Some(step)) => Some(step_sentence(step, alias)),
                _ if view.blocked && !view.removed => Some(tr("Sync review needed").to_owned()),
                _ => None,
            };
            if let (DatabasePhase::Error, Some(error)) = (live.phase, &live.error) {
                second = second.child(line(shown(error), danger));
            } else if let Some(note) = note {
                second = second.child(line(shown(&note), muted));
            }
            if view.environment == DatabaseEnvironment::Prod
                && let Some(left) = writable_left(live.writable_until_ms)
            {
                second = second.child(
                    div().mt(rems(0.25)).flex().child(
                        div()
                            .flex()
                            .items_center()
                            .gap(rems(0.25))
                            .px(rems(0.375))
                            .py(px(2.))
                            .rounded(rems(0.375))
                            .bg(ui::mix(danger, gpui::transparent_black(), 0.1))
                            .text_size(rems(0.75))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(danger)
                            .child(ui::icon("lock-open").size(rems(0.75)))
                            .child(message("Writes on · {0}", &[&left])),
                    ),
                );
            }
        } else {
            if let Some(server) = database.server.as_ref().filter(|_| !unsupported) {
                first = first.child(line(format!("TLS · {}", tls_label(server.tls)), muted));
                second = second.child(line(tr("No local port"), muted));
            }
            if view.blocked {
                second = second.child(line(tr("Sync review needed"), muted));
            }
        }
        if compact {
            second = second.w_full().pt_0();
        } else {
            second = second.child(synced);
        }
        let mut actions = ui::cell()
            .when(compact, |cell| cell.w_full())
            .when(!compact, |cell| cell.flex_1())
            .flex_wrap()
            .px(rems(0.75))
            .flex()
            .items_center()
            .justify_end()
            .gap(rems(0.25));
        let console = !view.removed && !unsupported && library.console(&id);
        if console && !compact {
            let target = id.clone();
            actions = actions.child(
                ui::small_button(element("database-open"), Some("square-terminal"), tr("Open console"))
                    .outline()
                    .on_click(cx.listener(move |page, _, window, cx| {
                        cx.stop_propagation();
                        page.launch(Open::Database(target.clone()), window, cx)
                    })),
            );
        }
        if controllable && (!compact || view.removed) {
            let verb = if running {
                tr("Stop local port")
            } else if live.phase == DatabasePhase::Error {
                tr("Retry local port")
            } else {
                tr("Start local port")
            };
            let (target, action) = (id.clone(), if running { PortAction::Stop } else { PortAction::Start });
            let button = ui::small_button(
                element("database-toggle"),
                Some(if running { "square" } else { "play" }),
                verb,
            );
            actions = actions.child(
                if running { button.outline() } else { button }
                    .tooltip(if running {
                        tr("Stop the local port other apps connect to")
                    } else {
                        tr("Start the local port other apps connect to")
                    })
                    .disabled(ports_busy || live.phase == DatabasePhase::Stopping)
                    .on_click(cx.listener(move |page, _, window, cx| {
                        cx.stop_propagation();
                        page.port(action, &target, window, cx)
                    })),
            );
        }
        let selectable = !view.removed;
        ui::table_row(element("database"), last, cx)
            .relative()
            .items_start()
            .when(open, |row| {
                row.bg(ui::selected(cx)).child(
                    div()
                        .absolute()
                        .left_0()
                        .top_0()
                        .bottom_0()
                        .w(px(2.))
                        .bg(primary),
                )
            })
            .when(selectable, |row| {
                row.cursor_pointer()
                    .on_click(cx.listener(move |page, _, _, cx| {
                        if page.selected.as_ref() != Some(&id) {
                            page.select(Some(id.clone()), cx);
                        }
                        page.clicked_row = Some(id.clone());
                    }))
            })
            .when(compact, |row| row.flex_col())
            .child(first)
            .when(!compact || controllable || view.blocked, |row| row.child(second))
            .when(!compact || (view.removed && controllable), |row| row.child(actions.py(rems(0.6))))
            .into_any_element()
    }

    /// A database of a library read through another program, which names it and its route only.
    fn catalog_row(&self, index: usize, database: &crate::databases::Database, last: bool, cx: &mut Context<Self>) -> AnyElement {
        let id = database.id.clone();
        ui::table_row(ElementId::NamedInteger("database".into(), index as u64), last, cx)
            .child(
                ui::cell()
                    .w(relative(DATABASE))
                    .child(div().truncate().font_weight(FontWeight::MEDIUM).child(database.name.clone()))
                    .child(ui::detail(database.target.clone(), cx)),
            )
            .child(
                ui::cell()
                    .w(relative(CONNECTION))
                    .child(database.kind.clone())
                    .child(ui::detail(database.route.clone(), cx)),
            )
            .child(
                ui::cell().flex_1().px(rems(0.75)).flex().justify_end().child(
                    ui::small_button(
                        ElementId::NamedInteger("database-open".into(), index as u64),
                        Some("square-terminal"),
                        tr("Open console"),
                    )
                    .outline()
                    .on_click(cx.listener(move |page, _, window, cx| {
                        page.launch(Open::Database(id.clone()), window, cx)
                    })),
                ),
            )
            .into_any_element()
    }

    fn table(&self, rows: Vec<AnyElement>, matched: bool, cx: &App) -> Div {
        let head = ui::table_head(cx)
            .child(ui::cell().w(relative(DATABASE)).child(tr("Database")))
            .child(ui::cell().w(relative(CONNECTION)).child(if self.ports.is_some() { tr("Local port") } else { tr("Connection") }))
            .child(ui::cell().flex_1());
        ui::table(cx).child(head).children(rows).when(!matched, |table| {
            table.child(
                div()
                    .p(rems(2.))
                    .text_center()
                    .text_size(rems(0.875))
                    .text_color(cx.theme().muted_foreground)
                    .child(tr("No databases match this search.")),
            )
        })
    }

    /// What AI tools on this device may do with the database, summarized, and the way to the AI access settings.
    fn ai_access(&self, view: &DatabaseView, library: &Library, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (muted, border) = (theme.muted_foreground, theme.border);
        let database = &view.database;
        let kind = database.kind();
        if database.rds().is_some_and(|rds| rds.needs_profile()) {
            return details_box(cx).child(group(tr("AI access"), cx)
                .child(ui::hint(tr("AI access is unavailable for this AWS route or authentication method."), cx)));
        }
        let read = self
            .read
            .as_ref()
            .filter(|read| read.id == database.id)
            .and_then(|read| read.ai.as_ref())
            .and_then(|ai| ai.as_ref().ok());
        let host = route_host(database);
        let alias = host.and_then(|host| library.alias(host));
        let private = database.network == DatabaseNetwork::Private;
        // The host the database goes through, as its own details say it: allowed itself, through a Group, or not.
        let route_host = host.zip(read).and_then(|(host, read)| {
            access::HostAccess::of(&read.rows, host, &library.groups_of(host))
        });
        let route_allowed = !private || route_host.as_ref().is_some_and(access::HostAccess::allowed);
        let granted = read.is_some_and(|read| {
            read.rows.databases.iter().any(|row| row.id == database.id && row.allowed)
        });
        // The same words as the database's row in Settings → AI access.
        let route_access = if private && alias.is_none() {
            access::RouteAccess::Missing
        } else if route_allowed {
            access::RouteAccess::Open
        } else {
            access::RouteAccess::Refused
        };
        let service = read.map_or(access::Service::Unknown, |read| read.service);
        let blocked = access::access_block(service, route_access);
        let sql = access::sql_status(service, granted, route_access);
        let port = if database.local_port.is_none() {
            tr("No port configured")
        } else {
            blocked.unwrap_or(if view.blocked { tr("Needs sync review to start") } else { tr("Allowed") })
        };
        let source = route_host
            .as_ref()
            .and_then(|host| access::source(host.direct, host.via()))
            .map_or_else(|| tr("Host access required").to_owned(), |source| message("Host allowed: {0}", &[&source]));
        let route = match alias {
            Some(alias) => Some(message("Via {0}{1}", &[&shown(alias), &(if read.is_some() { format!(" · {source}") } else { String::new() })])),
            None if private => Some(tr("Route host unavailable").to_owned()),
            None if kind == DatabaseKind::CloudSql => Some(tr("Public IP").to_owned()),
            None => None,
        };
        let fact = |term: &'static str, value: &'static str| {
            div()
                .child(div().text_color(muted).child(term))
                .child(div().font_weight(FontWeight::MEDIUM).child(value))
        };
        let summary = div()
            .flex()
            .flex_col()
            .gap(rems(0.375))
            .text_size(rems(0.75))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_x(rems(1.25))
                    .gap_y(rems(0.25))
                    .child(fact(tr("Direct SQL access"), sql))
                    .when(kind == DatabaseKind::CloudSql, |facts| facts.child(fact(tr("Local port access"), port))),
            )
            .children(route.map(|route| div().text_color(muted).child(route)))
            .when(kind == DatabaseKind::Postgres, |summary| {
                summary
                    .child(div().text_color(muted).child(
                        tr("SQL runs over Lunport's own connection to the server; no password is shared."),
                    ))
                    .when(granted, |summary| {
                        summary.child(div().text_color(muted).child(
                            tr("Read queries run in read-only transactions. That stops a statement's own writes, but not everything a statement can do, so use a database user that can only read."),
                        ))
                    })
            });
        div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .p(rems(0.75))
            .border_1()
            .border_color(border)
            .rounded(rems(0.5))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(rems(0.5))
                    .child(div().text_size(rems(0.875)).font_weight(FontWeight::MEDIUM).child(tr("AI access")))
                    .child(
                        ui::small_button("database-ai-access", None, tr("Manage AI access"))
                            .outline()
                            .on_click({
                                let id = database.id.clone();
                                move |_, _, cx| {
                                    crate::settings::open_ai_access_at(crate::settings::AiTarget::Database(id.clone()), cx)
                                }
                            }),
                    ),
            )
            .child(summary)
    }

    /// Keep destructive actions away from Open console and Edit.
    fn management(&self, view: &DatabaseView, library: &Library, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let mut parts = Vec::new();
        if supported(view.database.kind()) {
            parts.push(self.ai_access(view, library, cx).into_any_element());
        } else {
            parts.push(ui::hint(tr(UNSUPPORTED_KIND), cx).into_any_element());
        }
        let delete = view.clone();
        let locked = self.busy || self.editable(&view.database.id).is_none()
            || crate::databases::change_block(library.editable, view.blocked, active(&view.live)).is_some();
        parts.push(
            div().child(
                ui::small_button("database-delete", Some("trash-2"), tr("Delete database"))
                    .outline()
                    .text_color(cx.theme().danger)
                    .disabled(locked)
                    .on_click(cx.listener(move |page, _, window, cx| {
                        page.confirm_delete(&delete, window, cx)
                    })),
            ).into_any_element(),
        );
        parts
    }

    /// The details of a server: where it is and how it is reached, its encryption, its connection URL and the password this device
    /// holds for it.
    fn server_details(&self, view: &DatabaseView, library: &Library, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = cx.theme();
        let (muted, warning, danger) = (theme.muted_foreground, theme.warning, theme.danger);
        let database = &view.database;
        let alias = route_host(database).and_then(|host| library.alias(host));
        let mut connection = details_box(cx);
        if let Some(server) = &database.server {
            let mut route = div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_x(rems(0.25))
                .text_size(rems(0.875))
                .child("Lunport");
            if let Some(instance) = database.rds().and_then(|target| target.ssm_instance.as_deref()) {
                route = route.child("→").child(format!("AWS SSM · {instance}"));
            } else if route_host(database).is_some() {
                route = route.child("→").child(match alias {
                    Some(alias) => div().child(shown(alias)),
                    None => div()
                        .flex()
                        .items_center()
                        .gap(rems(0.25))
                        .text_color(warning)
                        .child(ui::icon("triangle-alert").size(rems(0.75)))
                        .child(tr(HOST_UNAVAILABLE)),
                });
            }
            route = route.child("→").child(
                div()
                    .font_family(ui::mono(cx))
                    .text_size(rems(0.75))
                    .child(shown(&server_address(server))),
            );
            connection = connection
                .child(group(tr("Route"), cx).child(route))
                .child(
                    group(tr("Encryption"), cx)
                        .child(div().text_size(rems(0.875)).child(tls_label(server.tls)))
                        .child(ui::hint(if server.rds.is_some() {
                            tr("TLS verifies the RDS endpoint with the AWS CA.")
                        } else { tls_description(server.tls) }, cx)),
                );
        }
        connection = connection.children(self.grants_section(&database.id, cx));
        if database.rds().is_none() && let Some(url) = server_url(database) {
            let copied = database.clone();
            connection = connection.child(
                group(tr("Connection URL"), cx)
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(rems(0.5))
                            .child(code(shown(&url), cx))
                            .child(
                                ui::small_button("database-copy-url", Some("copy"), tr("Copy URL"))
                                    .outline()
                                    .on_click(cx.listener(move |page, _, _, cx| page.copy_server_url(&copied, cx))),
                            ),
                    ),
            );
        }
        if database.rds().is_some_and(|target| target.needs_profile()) {
            let profile = self.read.as_ref().filter(|read| read.id == database.id && read.editable.is_some());
            if let Some(read) = profile {
                let label = read.profile.as_deref()
                    .unwrap_or(tr("Edit this database and choose an AWS profile on this computer before connecting."));
                connection = connection.child(group(tr("AWS profile"), cx).child(ui::hint(crate::ai_request::reveal(label), cx)));
            }
        }
        if database.server.is_some() && !database.rds().is_some_and(|target| target.iam) {
            let read = self
                .read
                .as_ref()
                .filter(|read| read.id == database.id)
                .and_then(|read| read.editable.as_ref());
            let (text, color) = match read {
                None => (tr("Checking for a saved password…").to_owned(), muted),
                Some(Err(error)) => (shown(error), danger),
                Some(Ok((_, state))) => (password_line(*state, view.synced).to_owned(), muted),
            };
            let holds = matches!(read, Some(Ok((_, state))) if has_password(*state));
            let forget = view.clone();
            connection = connection.child(
                group(tr("Password"), cx)
                    .child(div().text_size(rems(0.75)).text_color(color).child(text))
                    .when(holds, |group| {
                        group.child(
                            div().child(
                                ui::small_button("database-forget-password", Some("key-round"), tr("Forget password"))
                                    .outline()
                                    .disabled(self.busy)
                                    .on_click(cx.listener(move |page, _, window, cx| {
                                        page.confirm_forget(&forget, window, cx)
                                    })),
                            ),
                        )
                    }),
            );
        }
        let mut parts = vec![connection.into_any_element()];
        if database.rds().is_some() {
            parts.extend(self.port_details(view, library, cx));
        } else if alias.is_some()
            && let Some(draft) = tunnel_draft(database)
        {
            parts.push(
                div()
                    .child(
                        ui::small_button("database-create-tunnel", Some("arrow-left-right"), tr("Create tunnel…"))
                            .outline()
                            .disabled(self.busy || !library.editable)
                            .on_click(cx.listener(move |page, _, window, cx| {
                                page.create_tunnel(draft.clone(), window, cx)
                            })),
                    )
                    .into_any_element(),
            );
        }
        parts
    }

    /// Opens the Tunnels page with the editor of a new rule holding `draft`.
    fn create_tunnel(&mut self, draft: TunnelRule, window: &mut Window, cx: &mut Context<Self>) {
        let Some(connections) = self.connections.upgrade() else {
            return;
        };
        // The window shows the Tunnels page on its next turn, as it does for a page the sidebar opens.
        window.defer(cx, move |window, cx| {
            connections.update(cx, |connections, cx| connections.create_tunnel(draft, window, cx));
        });
    }

    /// The port belongs to other applications. Opening the console never requires starting it.
    fn port_details(&self, view: &DatabaseView, library: &Library, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let database = &view.database;
        let live = &view.live;
        let id = database.id.clone();
        let ports = self.ports.as_ref().map(|ports| ports.read(cx));
        let ports_busy = ports.is_some_and(|ports| ports.busy());
        let has_row = ports.is_some_and(|ports| ports.row(&id).is_some());
        let mut parts = Vec::new();
        if database.is_cloud_sql() && let Some(grants) = self.grants_section(&id, cx) {
            parts.push(grants.into_any_element());
        }
        if let Some(port) = live.port.or(database.local_port) {
            let (icon, label, action) = match live.phase {
                DatabasePhase::Error => ("rotate-cw", tr("Retry local port"), PortAction::Start),
                DatabasePhase::Stopped => ("play", tr("Start local port"), PortAction::Start),
                _ => ("square", tr("Stop local port"), PortAction::Stop),
            };
            let theme = cx.theme();
            let status = match live.phase {
                DatabasePhase::Running => theme.success,
                DatabasePhase::Error => theme.danger,
                _ => theme.muted_foreground,
            };
            let note = match (live.phase, live.step) {
                (DatabasePhase::Error, _) => live.error.as_deref().map(shown),
                (DatabasePhase::Running, _) => Some(connections_line(live.connections)),
                (DatabasePhase::Starting, Some(step)) => Some(step_sentence(step, route_host(database).and_then(|host| library.alias(host)))),
                (DatabasePhase::Stopped, _) => Some(tr("Start the local port to let other apps connect; the SQL console works without it.").into()),
                _ => None,
            };
            let control = ui::small_button("database-details-toggle", Some(icon), label)
                .outline()
                .disabled(ports_busy || !has_row || live.phase == DatabasePhase::Stopping)
                .on_click(cx.listener(move |page, _, window, cx| page.port(action, &id, window, cx)));
            parts.push(
                div().flex_none().flex().flex_col().gap(rems(0.25))
                    .child(
                        div().flex().flex_wrap().items_center().justify_between().gap(rems(0.5))
                            .child(
                                div().flex().flex_wrap().items_center().gap(rems(0.45))
                                    .child(ui::dot(status))
                                    .child(phase_label(live.phase))
                                    .child(div().font_family(ui::mono(cx)).text_size(rems(0.8)).child(format!("127.0.0.1:{port}"))),
                            )
                            .child(control),
                    )
                    .children(note.map(|note| ui::hint(note, cx).when(live.phase == DatabasePhase::Error, |hint| hint.text_color(status))))
                    .into_any_element(),
            );
            parts.push(self.access_card(view, library, has_row, ports_busy, cx).into_any_element());
        } else {
            parts.push(ui::hint(tr("No local port is shared. Edit this database to let other apps connect."), cx).into_any_element());
        }
        parts
    }

    /// What other apps connect to the database's local port with: the way to the instance, the connection URL, the password,
    /// and the write lock of a prod database.
    fn access_card(&self, view: &DatabaseView, library: &Library, has_row: bool, ports_busy: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (success, primary, danger, muted) = (theme.success, theme.primary, theme.danger, theme.muted_foreground);
        let database = &view.database;
        let live = &view.live;
        let id = database.id.clone();
        let alias = route_host(database).and_then(|host| library.alias(host));
        let disabled = ports_busy || !has_row;
        let ports = self.ports.as_ref().map(|ports| ports.read(cx));
        let url = ports.and_then(|ports| ports.url(&id)).cloned();
        let mut route = div().text_size(rems(0.75));
        for (index, (label, state)) in route_parts(database, live, alias, self.iap(&id)).into_iter().enumerate() {
            if index > 0 {
                route = route.child(" → ");
            }
            route = route.child(div().text_color(match state {
                PartState::Done => success,
                PartState::Active => primary,
                PartState::Failed => danger,
                PartState::Idle => muted,
            }).child(shown(&label)));
        }
        let route = route.flex().flex_wrap().items_center();
        let act = |name: &'static str, icon: Option<&'static str>, label: &'static str, action: PortAction, cx: &mut Context<Self>| {
            let target = id.clone();
            ui::small_button(name, icon, label)
                .outline()
                .disabled(disabled)
                .on_click(cx.listener(move |page, _, window, cx| page.port(action, &target, window, cx)))
        };
        let address = match &url {
            Some(Ok(url)) => code(shown(url), cx),
            Some(Err(error)) => code(shown(error), cx).text_color(danger),
            None => code("…", cx).text_color(muted),
        };
        let running = ports.and_then(|ports| ports.row(&id)).and_then(|row| row.running_target.as_deref());
        let mut card = details_box(cx)
            .child(group(tr("Route"), cx).child(route).when(database.rds().is_some(), |group| {
                group.children(running.map(|target| ui::hint(crate::ai_request::reveal(target), cx)))
            }))
            .child(
                group(tr("Connection URL"), cx).child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(rems(0.5))
                        .child(address)
                        .child(act("database-copy-url", Some("copy"), tr("Copy URL"), PortAction::Url, cx))
                        .child(act("database-copy-jdbc", Some("copy"), tr("Copy JDBC URL"), PortAction::Jdbc, cx)),
                ),
            )
            .child(
                group(tr("Password"), cx)
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(rems(0.5))
                            .child(act("database-copy-password", Some("copy"), tr("Copy password"), PortAction::Password, cx))
                            .child(act("database-rotate-password", Some("rotate-cw"), tr("Rotate password"), PortAction::Rotate, cx)),
                    )
                    .child(ui::hint(
                        tr("Apps sign in to the local port with it. It stays in the keychain and is never shown."),
                        cx,
                    )),
            );
        if view.environment == DatabaseEnvironment::Prod {
            let left = writable_left(live.writable_until_ms);
            let seconds = writable_seconds(live.writable_until_ms);
            let hint = match (&left, live.phase) {
                (Some(_), _) if database.rds().is_some() => Some(tr("Relocking blocks new connections and closes existing sessions once idle.")),
                (None, DatabasePhase::Running) if database.rds().is_some() => Some(tr("For production RDS, unlock writes in Lunport before connecting to the local port.")),
                (Some(_), _) => Some(tr("Open connections stay read-only until their apps reconnect.")),
                (None, DatabasePhase::Running) => Some(tr("Connections open read-only until you unlock writes.")),
                (None, DatabasePhase::Stopped | DatabasePhase::Error) => {
                    Some(tr("Start the database before you unlock writes."))
                }
                _ => None,
            };
            let buttons = match &left {
                None => {
                    let target = id.clone();
                    div().child(
                        ui::small_button("database-unlock", Some("lock"), tr("Locked"))
                            .outline()
                            .tooltip(tr("Unlock writes for 15 minutes"))
                            .disabled(disabled || live.phase != DatabasePhase::Running)
                            .on_click(cx.listener(move |page, _, window, cx| {
                                page.port(PortAction::Unlock, &target, window, cx)
                            })),
                    )
                }
                Some(left) => {
                    let target = id.clone();
                    div()
                        .child(
                            ui::small_button("database-lock", Some("lock-open"), message("Writes on · {0}", &[&left]))
                                .danger()
                                .tooltip(tr("Lock writes again"))
                                .disabled(disabled)
                                .on_click(cx.listener(move |page, _, window, cx| {
                                    page.port(PortAction::Lock, &target, window, cx)
                                })),
                        )
                        .when(database.is_cloud_sql(), |actions| actions.child(
                            act("database-reconnect", None, tr("Reconnect now"), PortAction::Reconnect, cx)
                        ))
                }
            };
            card = card.child(
                group(tr("Write lock"), cx)
                    .child(buttons.flex().flex_wrap().items_center().gap(rems(0.5)))
                    .when_some(seconds.filter(|seconds| *seconds < LOCKING_SOON_SECONDS), |group, seconds| {
                        group.child(
                            div()
                                .text_size(rems(0.75))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(danger)
                                .child(message("Writes lock again in {0} s.", &[&seconds])),
                        )
                    })
                    .children(hint.map(|hint| ui::hint(hint, cx))),
            );
        }
        card
    }

    /// Connection values come from the saved target, never from the password store.
    fn connection_fields(&self, database: &SavedDatabase, cx: &mut Context<Self>) -> Div {
        let muted = cx.theme().muted_foreground;
        let mut fields = vec![(tr("Default database"), Some(database.default_database.as_str()))];
        let address;
        if let Some(server) = &database.server {
            address = server_address(server);
            fields.push((tr("Server"), Some(address.as_str())));
            fields.push((tr("Username"), Some(server.user.as_str())));
            if let Some(rds) = &server.rds {
                fields.push((tr("AWS account"), Some(rds.account_id.as_str())));
                fields.push((tr("Region"), Some(rds.region.as_str())));
                fields.push((tr("Authentication"), Some(if rds.iam { "IAM" } else { tr("Password") })));
            }
        } else {
            fields.extend([
                (tr("Instance"), Some(database.instance.as_str())),
                (tr("Project"), Some(database.project.as_str())),
                (tr("Region"), Some(database.region.as_str())),
            ]);
            if database.profile.is_some() {
                fields.push((tr("Google Cloud profile"), database.profile.as_deref()));
            }
            fields.push((tr("Google account"), database.account.as_deref()));
        }
        let default_account = crate::workspace::account_label(&GoogleIdentity::new(database.profile.as_deref(), None));
        div().flex_none().flex().flex_col()
            .children(fields.into_iter().enumerate().map(|(index, (label, text))| {
                let value = crate::ai_request::reveal(text.unwrap_or(&default_account));
                let copyable = text.is_some_and(|raw| !raw.is_empty() && value == raw);
                div().flex().items_center().min_h(rems(1.6)).gap(rems(0.5))
                    .text_size(rems(0.8))
                    .child(div().w(relative(0.34)).flex_none().text_color(muted).child(label))
                    .child(div().flex_1().min_w_0().font_weight(FontWeight::MEDIUM).child(value.clone()))
                    .when(copyable, |field| {
                        field.child(
                            ui::icon_button(ElementId::named_usize("database-field", index), "copy", tr("Copy value"))
                                .size(rems(1.5)).text_color(muted)
                                .tooltip(message("Copy {0}", &[&label]))
                                .on_click(cx.listener(move |page, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(value.clone()));
                                    page.notice = Some(tr("Copied").into());
                                    cx.notify();
                                })),
                        )
                    })
            }))
    }

    /// The heading stays visible when scrolling through a long URL or switching between databases.
    fn details(&self, view: &DatabaseView, library: &Library, full: bool, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let (border, card, muted, success) = (theme.border, theme.group_box, theme.muted_foreground, theme.success);
        let database = &view.database;
        let supported = supported(database.kind());
        let reason = crate::databases::change_block(library.editable, view.blocked, active(&view.live));
        let mut header = div().flex_none().flex().flex_col().gap(rems(0.625))
            .p(rems(1.)).border_b_1().border_color(border);
        let close = if full {
            ui::icon_button("database-details-close", "arrow-left", tr("Back to databases"))
        } else {
            ui::icon_button("database-details-close", "close", tr("Close details"))
        }.on_click(cx.listener(|page, _, _, cx| page.select(None, cx)));
        let (back, close) = if full { (Some(close), None) } else { (None, Some(close)) };
        let name = shown(&database.name);
        header = header.child(
            div().flex().items_center().gap(rems(0.5))
                .children(back)
                .child(
                    div().id("database-title").flex_1().min_w_0().truncate()
                        .text_size(rems(1.125)).font_weight(FontWeight::SEMIBOLD)
                        .child(name.clone())
                        .tooltip(move |window, cx| gpui_component::tooltip::Tooltip::new(name.clone()).build(window, cx)),
                )
                .child(environment_badge(view.environment, cx))
                .child(kind_badge(database.kind(), cx))
                .children(close),
        );
        if supported {
            let open = database.id.clone();
            let edit = database.id.clone();
            let page = cx.weak_entity();
            let tabs = ui::tabs(
                "database-details-tab", &[tr("Connection"), tr("Management")], usize::from(self.managing),
                move |index, _, cx| {
                    let _ = page.update(cx, |page, cx| {
                        page.managing = index == 1;
                        cx.notify();
                    });
                }, cx,
            );
            header = header.child(
                div().flex().flex_wrap().items_center().justify_between().gap(rems(0.625))
                    .child(tabs)
                    .child(
                        div().flex().flex_wrap().items_center().gap(rems(0.5))
                            .child(
                                ui::small_button("database-edit", Some("pencil"), tr("Edit"))
                                    .outline()
                                    .disabled(self.busy || reason.is_some())
                                    .on_click(cx.listener(move |page, _, window, cx| {
                                        page.launch(Open::EditDatabase(edit.clone()), window, cx)
                                    })),
                            )
                            .when(!view.removed && library.console(&open), |actions| {
                                actions.child(
                                    ui::small_button("database-details-open", Some("square-terminal"), tr("Open console"))
                                        .primary()
                                        .on_click(cx.listener(move |page, _, window, cx| {
                                            page.launch(Open::Database(open.clone()), window, cx)
                                        })),
                                )
                            }),
                    ),
            );
        }
        let notice = self.notice.clone().or_else(|| {
            self.ports.as_ref()?.read(cx).notice().filter(|(_, failed)| !failed).map(|(text, _)| text.to_owned())
        });
        let parts = if self.managing || !supported {
            self.management(view, library, cx)
        } else {
            let mut parts = vec![self.connection_fields(database, cx).into_any_element()];
            parts.extend(if database.kind() == DatabaseKind::CloudSql {
                self.port_details(view, library, cx)
            } else {
                self.server_details(view, library, cx)
            });
            parts
        };
        div()
            .id("database-details")
            .h_full()
            .when(full, |pane| pane.w_full())
            .when(!full, |pane| pane.w(relative(0.55)).min_w(rems(DETAILS_MIN)).max_w(rems(42.)).border_l_1().border_color(border))
            .flex_none()
            .flex()
            .flex_col()
            .bg(card)
            .child(header.children(reason.map(|reason| ui::hint(reason, cx))))
            .children(notice.map(|text| {
                div().flex_none().flex().items_center().gap(rems(0.375))
                    .px(rems(1.)).py(rems(0.4)).bg(ui::mix(success, card, 0.08))
                    .text_size(rems(0.8)).text_color(muted)
                    .child(ui::icon("check").size(rems(0.875)).text_color(success))
                    .child(div().min_w_0().child(text))
            }))
            .child(
                div()
                    .id(SharedString::from(format!("database-details-{}-{}", database.id, self.managing)))
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(rems(1.))
                    .flex()
                    .flex_col()
                    .gap(rems(0.875))
                    .text_size(rems(0.875))
                    .children(parts),
            )
            .into_any_element()
    }
}

impl Render for DatabasesPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let library = self.library(cx);
        let views = self.views(cx);
        let needle = self.search.read(cx).value().trim().to_lowercase();
        let ports_busy = self.ports.as_ref().is_some_and(|ports| ports.read(cx).busy());
        let failed = self
            .ports
            .as_ref()
            .and_then(|ports| ports.read(cx).notice().filter(|(_, failed)| *failed).map(|(notice, _)| notice.to_owned()));
        let muted = cx.theme().muted_foreground;
        let count = match &views {
            Some(Ok(views)) => Some(views.len()),
            None if self.core.is_none() => Some(library.catalog.len()),
            _ => None,
        };
        let shown_view = self.selected.as_ref().and_then(|id| {
            views.as_ref()?.as_ref().ok()?.iter()
                .find(|view| !view.removed && view.database.id == *id && search_text(view).contains(&needle))
                .cloned()
        });
        let compact = shown_view.is_some();
        let collapsed = self.connections.upgrade().is_some_and(|c| c.read(cx).navigation_collapsed);
        let rem = window.rem_size();
        let width = window.viewport_size().width - rem * if collapsed { ui::NAVIGATION_RAIL } else { ui::NAVIGATION_WIDTH };
        let full = compact && !split_fits(width, rem);
        let mut page = ui::page("databases-page")
            .flex_1()
            .min_w_0()
            .when(compact, |page| page.p(rems(1.)).gap(rems(0.875)))
            .child(self.header(count, compact, &library, cx))
            .when(compact, |page| page.child(ui::search_field(&self.search, cx)))
            .when(!compact, |page| page.child(self.search_row(cx)))
            .children(self.earlier_notice().map(|notice| {
                details_box(cx)
                    .p(rems(0.75))
                    .text_size(rems(0.875))
                    .text_color(cx.theme().muted_foreground)
                    .child(notice)
            }));
        let problem = self
            .error
            .clone()
            .or(failed)
            .or_else(|| views.as_ref().and_then(|views| views.as_ref().err()).cloned());
        let alert = problem.map(|problem| {
            ui::alert(
                shown(&problem),
                Some(
                    ui::small_button("databases-refresh", None, tr("Refresh"))
                        .ghost()
                        .on_click(cx.listener(|page, _, _, cx| {
                            page.error = None;
                            if let Some(ports) = &page.ports {
                                ports.update(cx, |ports, _| ports.clear_notice());
                            }
                            if let Some(connections) = page.connections.upgrade() {
                                connections.update(cx, |connections, cx| connections.refresh(cx));
                            }
                            cx.notify();
                        }))
                        .into_any_element(),
                ),
                cx,
            )
        });
        let body = match views {
            None if self.core.is_some() => div()
                .py(rems(3.))
                .text_center()
                .text_size(rems(0.875))
                .text_color(muted)
                .child(tr("Loading databases…")),
            None => {
                let rows: Vec<_> = library
                    .catalog
                    .iter()
                    .filter(|database| {
                        format!("{} {} {}", database.name, database.kind, database.target)
                            .to_lowercase()
                            .contains(&needle)
                    })
                    .collect();
                let count = rows.len();
                let rows: Vec<_> = rows
                    .into_iter()
                    .enumerate()
                    .map(|(index, database)| self.catalog_row(index, database, index + 1 == count, cx))
                    .collect();
                if library.catalog.is_empty() {
                    empty(cx)
                } else {
                    self.table(rows, count > 0, cx)
                }
            }
            Some(Err(_)) => div(),
            Some(Ok(views)) if views.is_empty() => empty(cx),
            Some(Ok(views)) => {
                let visible: Vec<&DatabaseView> = views
                    .iter()
                    .filter(|view| search_text(view).contains(&needle))
                    .collect();
                let count = visible.len();
                let rows = visible
                    .iter()
                    .enumerate()
                    .map(|(index, view)| {
                        let open = shown_view.as_ref().is_some_and(|shown| shown.database.id == view.database.id);
                        self.row(index, view, &library, open, compact, ports_busy, index + 1 == count, cx)
                    })
                    .collect();
                if compact { ui::table(cx).children(rows) } else { self.table(rows, count > 0, cx) }
            }
        };
        page = page.child(body);
        let can_open = shown_view.as_ref().is_some_and(|view| {
            supported(view.database.kind()) && library.console(&view.database.id)
        });
        let details = shown_view.map(|view| self.details(&view, &library, full, cx));
        let drawer = self.drawer.as_ref().map(|drawer| {
            let editor = drawer.editor.clone();
            let dismiss = editor.clone();
            ui::layer(
                "database-editor-layer",
                window,
                move |window, cx| dismiss.update(cx, |editor, cx| editor.request_close(window, cx)),
                ui::drawer("database-editor-drawer", editor, cx),
            )
        });
        div()
            .id("databases")
            .relative()
            .size_full()
            // Capture the second press before a button that moved under the pointer can receive it.
            .capture_any_mouse_down(cx.listener(move |page, event: &gpui::MouseDownEvent, window, cx| {
                if let Some(id) = page.clicked_row.take()
                    && event.button == gpui::MouseButton::Left
                    && event.click_count == 2
                    && page.drawer.is_none()
                    && page.selected.as_ref() == Some(&id)
                {
                    window.prevent_default();
                    cx.stop_propagation();
                    if can_open {
                        page.launch(Open::Database(id), window, cx);
                    }
                }
            }))
            .on_action(cx.listener(|page, _: &DismissEditor, window, cx| {
                if let Some(drawer) = &page.drawer {
                    drawer
                        .editor
                        .clone()
                        .update(cx, |editor, cx| editor.request_close(window, cx));
                } else if page.selected.is_some() {
                    page.select(None, cx);
                } else {
                    cx.propagate();
                }
            }))
            .flex()
            .flex_col()
            .children(alert.map(|alert| div().id("databases-alert").max_h(relative(0.3)).overflow_y_scroll().child(alert)))
            .child(
                div().flex_1().min_h_0().flex()
                    .when(!full, |split| split.child(page))
                    .children(details),
            )
            .children(drawer)
    }
}

/// What the page shows before anything is saved.
fn empty(cx: &App) -> Div {
    ui::placeholder(
        "database",
        tr("Your databases, within reach"),
        tr("Save a PostgreSQL server to query it in Lunport's console, or a Cloud SQL instance that Lunport offers to your other apps on a local port, signed in with your Google account."),
        cx,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_panes_have_room_at_the_current_text_size() {
        assert!(!split_fits(px(590.), px(15.)));
        assert!(split_fits(px(880.), px(15.)));
        assert!(!split_fits(px(880.), px(19.)));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn database_search_matches_the_named_account_and_default_database() {
        let mut view = preview_mysql();
        view.database = lunport_service::desktop_core::database_editor::new_database(DatabaseKind::CloudSql);
        view.database.account = Some("frank@example.com".into());
        view.database.default_database = "Orders".into();
        assert!(search_text(&view).contains("frank@example.com"));
        assert!(search_text(&view).contains("orders"));
        view.database.profile = Some("Acme".into());
        assert!(search_text(&view).contains("acme"));
        view.database.account = None;
        assert!(!search_text(&view).contains("frank@example.com"));
    }
}
