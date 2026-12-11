//! A direct PostgreSQL console backed by the workspace's owned session, laid out as the web interface's database console: the
//! database's explorer beside a toolbar, the SQL editor and the results of the last run.
use gpui::{App, Context, Entity, FocusHandle, Focusable, Window, div, prelude::*, relative, rems};
use gpui_component::{
    ActiveTheme, RopeExt,
    input::{InputEvent, InputState},
};
use lunport_service::desktop_core::{
    DesktopCore,
    database_editor::SavedDatabase,
    sql::{
        ConsoleColumn, ConsoleOpened, ConsoleRun, ExportFormat, SchemaTree, SqlOpen, SqlRequest,
        ports::DatabaseEnvironment,
    },
};
use std::{collections::{HashMap, HashSet}, sync::Arc};
use tokio::{runtime::Handle, sync::watch};

mod batch;
mod completion;
mod editor;
mod execution;
mod explorer;
mod format;
mod grid;
#[cfg(debug_assertions)]
mod preview;
mod smoke;
mod statements;
mod toolbar;
mod tree;
use execution::ResultTab;
pub(super) use explorer::ExplorerRequest;
#[cfg(debug_assertions)]
pub(super) use preview::{preview, preview_database};
pub(super) use smoke::smoke;

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Connecting,
    Password,
    LockConfirmation,
    Ready,
    Running,
    Schema,
    Closed,
}

struct Grid {
    columns: Vec<ConsoleColumn>,
    rows: Vec<Vec<Option<String>>>,
    result_id: u32,
    count: u32,
    offset: u32,
    page_size: u32,
    first_column: usize,
    selected_row: Option<usize>,
    /// Whether the selected row's details are shown beside the grid.
    details: bool,
    /// The column of the selected row whose whole value the details show.
    expanded: Option<usize>,
}

/// The saved database the console's connection details describe, as the library lists it when the console opens.
#[derive(Clone)]
struct Record {
    environment: DatabaseEnvironment,
    database: SavedDatabase,
    /// The name of the host the database is reached through, while the library still has that host.
    via: Option<String>,
}

/// A table opened alongside the SQL editor. It shares the editor's connection and owns its results.
pub(super) struct TablePreview {
    pub(super) schema: String,
    pub(super) relation: String,
    pub(super) columns: bool,
}

pub(super) fn table_label(relation: &str) -> String {
    format::line(relation, 200)
}

pub(super) struct Closed;
impl gpui::EventEmitter<Closed> for SqlConsole {}

pub(super) struct SqlConsole {
    core: Arc<DesktopCore>,
    runtime: Handle,
    database: String,
    tab_id: String,
    id: String,
    editor: Entity<InputState>,
    /// The schema the editor completes from, once the console has read it.
    names: editor::SchemaNames,
    password: Entity<InputState>,
    phase: Phase,
    fixture: Option<Arc<smoke::Fixture>>,
    approval: Option<Entity<crate::approval::ApprovalView>>,
    prompt_task: Option<gpui::Task<()>>,
    /// Where an approval asked for while connecting leads.
    connection_info: Option<String>,
    /// The session as it opened: its read-only mode, its user and its encryption.
    opened: Option<ConsoleOpened>,
    record: Option<Record>,
    status: String,
    results: Vec<ResultTab>,
    selected: usize,
    cancel_request: Option<watch::Sender<u64>>,
    run_table: Option<usize>,
    table_focus: FocusHandle,
    schema: Option<SchemaTree>,
    schema_error: Option<String>,
    /// The schema tree's open branches; none until one is opened or closed, which shows the first schema's tables.
    tree_open: Option<HashSet<String>>,
    /// The branches folded while a filter is typed; cleared when the filter changes.
    filter_folded: HashSet<String>,
    /// The explorer's filter and open databases, shared by the Workspace's consoles.
    explorer: Entity<explorer::Explorer>,
    explorer_watch: Vec<gpui::Subscription>,
    explorer_scroll: gpui::ScrollHandle,
    /// The Workspace the console is a tab of, which lists its other consoles.
    workspace: Option<gpui::WeakEntity<super::Workspace>>,
    tables: HashMap<usize, TablePreview>,
    table_id: Option<usize>,
    /// The results and selection of each document out of sight. None names the SQL editor.
    stash: HashMap<Option<usize>, (Vec<ResultTab>, usize)>,
    open_task: Option<tokio::task::AbortHandle>,
    generation: u64,
    /// Where the result grid has scrolled to: its columns sideways, its rows under the column names.
    grid_scroll: gpui::ScrollHandle,
    grid_rows_scroll: gpui::ScrollHandle,
}

/// Whether closing a console would lose something: the SQL typed in its editor, or a statement that is still running.
fn loses_work(sql: &str, running: bool) -> bool {
    running || !sql.trim().is_empty()
}

impl SqlConsole {
    /// Whether closing the console's tab would lose typed SQL or stop a running statement.
    pub(super) fn holds_work(&self, cx: &App) -> bool {
        loses_work(&self.editor.read(cx).value(), self.phase == Phase::Running)
    }

    pub(super) fn working(&self) -> bool {
        matches!(
            self.phase,
            Phase::Connecting | Phase::Running | Phase::Schema
        )
    }

    pub(super) fn environment(&self) -> Option<DatabaseEnvironment> {
        self.record.as_ref().map(|record| record.environment)
    }

    pub(super) fn database_id(&self) -> &str {
        &self.database
    }

    pub(super) fn is_closed(&self) -> bool {
        self.phase == Phase::Closed
    }

    pub(super) fn new(
        core: Arc<DesktopCore>,
        runtime: Handle,
        database_id: String,
        console_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut this = Self::disconnected(core, runtime, database_id, console_id, window, cx);
        this.connect(SqlRequest::Connect, cx);
        this
    }

    fn disconnected(
        core: Arc<DesktopCore>,
        runtime: Handle,
        database_id: String,
        console_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        execution::bind_keys(cx);
        editor::match_theme(cx);
        cx.observe_global::<gpui_component::Theme>(|_, cx| editor::match_theme(cx))
            .detach();
        let names = editor::SchemaNames::default();
        let editor = cx.new(|cx| editor::state(&names, window, cx));
        let mut digits = execution::line_number_digits(editor.read(cx).text().lines_len());
        cx.subscribe(&editor, move |_, editor, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                let next = execution::line_number_digits(editor.read(cx).text().lines_len());
                if digits != next {
                    digits = next;
                    cx.notify();
                }
            }
        })
        .detach();
        let password = Self::password_field(window, cx);
        let explorer = cx.new(|cx| explorer::Explorer::new(&database_id, window, cx));
        let mut this = Self {
            core,
            runtime,
            database: database_id,
            tab_id: console_id,
            id: String::new(),
            editor,
            names,
            password,
            phase: Phase::Closed,
            fixture: None,
            approval: None,
            prompt_task: None,
            connection_info: None,
            opened: None,
            record: None,
            status: String::new(),
            results: Vec::new(),
            selected: 0,
            cancel_request: None,
            run_table: None,
            table_focus: cx.focus_handle(),
            schema: None,
            schema_error: None,
            tree_open: None,
            filter_folded: HashSet::new(),
            explorer,
            explorer_watch: Vec::new(),
            explorer_scroll: gpui::ScrollHandle::new(),
            workspace: None,
            tables: HashMap::new(),
            table_id: None,
            stash: HashMap::new(),
            open_task: None,
            generation: 0,
            grid_scroll: gpui::ScrollHandle::new(),
            grid_rows_scroll: gpui::ScrollHandle::new(),
        };
        this.watch_explorer(cx);
        this
    }

    fn password_field(window: &mut Window, cx: &mut Context<Self>) -> Entity<InputState> {
        cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("Database password")
        })
    }

    /// Reads the saved database the connection details describe, as each open of the session asks for it.
    fn read_record(&mut self, cx: &mut Context<Self>) {
        let (core, id) = (self.core.clone(), self.database.clone());
        let read = cx.background_executor().spawn(async move {
            let view = core
                .sql()
                .database_views()
                .ok()?
                .into_iter()
                .find(|view| view.database.id == id)?;
            let via = view.database.via_host.as_ref().and_then(|host| {
                core.snapshot()
                    .ok()?
                    .hosts
                    .into_iter()
                    .find(|saved| &saved.id == host)
                    .map(|saved| saved.draft.alias)
            });
            Some(Record {
                environment: view.environment,
                database: view.database,
                via,
            })
        });
        cx.spawn(async move |view, cx| {
            let record = read.await;
            let _ = view.update(cx, |this, cx| {
                if record.is_some() {
                    this.record = record;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn connect(&mut self, request: SqlRequest, cx: &mut Context<Self>) {
        self.generation += 1;
        let generation = self.generation;
        if matches!(request, SqlRequest::Connect) {
            if !self.id.is_empty() {
                self.core.sql().close(&self.id);
            }
            // A queued query or cancellation still names its original connection after reconnect.
            self.id = format!("{}-{generation}", self.tab_id);
        }
        self.read_record(cx);
        self.refresh_listing(cx);
        self.phase = Phase::Connecting;
        self.status = "Connecting…".into();
        self.connection_info = None;
        self.opened = None;
        self.approval = None;
        self.results.clear();
        // Each document's results belong to the connection that just ended.
        self.stash.clear();
        self.selected = 0;
        self.reset_grid_scroll();
        self.cancel_request = None;
        self.schema = None;
        self.schema_error = None;
        self.names.set(None);
        let (core, id, db) = (self.core.clone(), self.id.clone(), self.database.clone());
        let (events, mut receive) = tokio::sync::watch::channel(None);
        let (approvals, routes) = core.sql_routes(Arc::new(move |prompt| {
            events.send_replace(prompt);
        }));
        let approvals = Arc::new(approvals);
        self.prompt_task = Some(cx.spawn(async move |view, cx| {
            while receive.changed().await.is_ok() {
                let prompt = receive.borrow_and_update().clone();
                if view
                    .update(cx, |this, cx| {
                        if this.generation != generation || this.phase != Phase::Connecting {
                            return;
                        }
                        this.connection_info = prompt.as_ref().and_then(|_| approvals.target());
                        this.approval = prompt.map(|prompt| {
                            let approvals = approvals.clone();
                            cx.new(move |_| {
                                crate::approval::ApprovalView::new(prompt, move |p, value| {
                                    approvals.answer(p, value)
                                })
                            })
                        });
                        cx.notify();
                    })
                    .is_err()
                {
                    break;
                }
            }
        }));
        let job = self.runtime.spawn(async move {
            let opened = core
                .sql()
                .open_with_routes(id.clone(), db, request, routes)
                .await?;
            let ended = match &opened {
                SqlOpen::Opened(_) => Some(core.sql().ended(&id)?),
                _ => None,
            };
            Ok::<_, String>((opened, ended))
        });
        self.open_task = Some(job.abort_handle());
        cx.spawn(async move |view, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let mut watch = None;
            let _ = view.update(cx, |this, cx| {
                if this.generation != generation {
                    return;
                }
                this.open_task = None;
                this.prompt_task = None;
                this.connection_info = None;
                this.approval = None;
                match result {
                    Ok((SqlOpen::PasswordRequired { message }, _)) => {
                        this.phase = Phase::Password;
                        this.status = message;
                    }
                    Ok((SqlOpen::LockUnsupported { message }, _)) => {
                        this.phase = Phase::LockConfirmation;
                        this.status = message;
                    }
                    Ok((SqlOpen::Opened(opened), ended)) => {
                        this.phase = Phase::Ready;
                        this.opened = Some(opened);
                        this.status.clear();
                        watch = ended;
                        // The explorer lists the database's schema as soon as the session is open.
                        this.read_schema(cx);
                    }
                    Err(e) => {
                        this.phase = Phase::Closed;
                        this.status = e;
                    }
                }
                cx.notify();
            });
            if let Some(ended) = watch {
                let reason = ended.await;
                let _ = view.update(cx, |this, cx| {
                    if this.generation == generation {
                        this.phase = Phase::Closed;
                        this.cancel_request = None;
                        this.connection_info = None;
                        this.opened = None;
                        this.status = reason;
                        cx.notify();
                    }
                });
            }
        })
        .detach();
        cx.notify();
    }

    fn disconnect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.generation += 1;
        if let Some(open) = self.open_task.take() {
            open.abort();
        }
        self.core.sql().close(&self.id);
        self.phase = Phase::Closed;
        self.cancel_request = None;
        self.results.clear();
        // Each document's results belong to the connection that just ended.
        self.stash.clear();
        self.selected = 0;
        self.reset_grid_scroll();
        self.prompt_task = None;
        self.approval = None;
        self.connection_info = None;
        self.opened = None;
        self.password = Self::password_field(window, cx);
        self.status = "Disconnected.".into();
        cx.notify();
    }

    fn submit_password(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.phase != Phase::Password {
            return;
        }
        let password = self.password.read(cx).value().to_string();
        self.password = Self::password_field(window, cx);
        self.connect(SqlRequest::Password(password), cx);
    }

    fn displayed(&self, generation: u64, result: u32) -> bool {
        self.generation == generation
            && self.phase == Phase::Ready
            && self.grid().is_some_and(|grid| grid.result_id == result)
    }

    fn export(&mut self, format: ExportFormat, cx: &mut Context<Self>) {
        let Some(result) = self.grid().map(|grid| grid.result_id) else {
            return;
        };
        let generation = self.generation;
        if !self.displayed(generation, result) {
            return;
        }
        let export = match self.core.sql().prepare_export(&self.id, result, format) {
            Ok(export) => export,
            Err(error) => {
                self.status = error;
                cx.notify();
                return;
            }
        };
        // The file is named after the database and the result, as the web console names it; a name holding a path separator would
        // make the default a path into another folder.
        let database = self.record.as_ref().map_or("Database", |record| record.database.name.as_str());
        let extension = match format {
            ExportFormat::Csv => "csv",
            ExportFormat::Json => "json",
        };
        let name = format!(
            "{}-result-{}.{extension}",
            database.replace(['/', '\\', ':'], "-"),
            self.selected + 1
        );
        let directory = std::env::home_dir().unwrap_or_else(|| ".".into());
        let destination = cx.prompt_for_new_path(&directory, Some(&name));
        cx.spawn(async move |view, cx| {
            let selection = destination
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()));
            let job = view.update(cx, |this, cx| {
                if !this.displayed(generation, result) {
                    return None;
                }
                let path = match selection {
                    Ok(Some(path)) => path,
                    Ok(None) => return None,
                    Err(error) => {
                        this.status = error;
                        cx.notify();
                        return None;
                    }
                };
                let core = this.core.clone();
                Some(
                    this.runtime
                        .spawn_blocking(move || core.sql().export(export, &path)),
                )
            });
            if let Ok(Some(job)) = job {
                let answer = job.await.map_err(|e| e.to_string()).and_then(|r| r);
                let _ = view.update(cx, |this, cx| {
                    if this.displayed(generation, result) {
                        this.status = answer.err().unwrap_or_default();
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    fn read_schema(&mut self, cx: &mut Context<Self>) {
        if self.phase != Phase::Ready {
            return;
        }
        self.phase = Phase::Schema;
        self.schema_error = None;
        let (core, id, generation) = (self.core.clone(), self.id.clone(), self.generation);
        let job = self
            .runtime
            .spawn(async move { core.sql().schema(&id).await });
        cx.spawn(async move |view, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = view.update(cx, |this, cx| {
                if this.generation != generation || this.phase != Phase::Schema {
                    return;
                }
                this.phase = Phase::Ready;
                match result {
                    Ok(schema) => {
                        this.names.set(Some(schema.clone()));
                        this.schema = Some(schema);
                    }
                    Err(e) => this.schema_error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn page(&mut self, forward: bool, cx: &mut Context<Self>) {
        let Some(grid) = self.grid() else {
            return;
        };
        let offset = if forward {
            grid.offset + grid.page_size
        } else {
            grid.offset.saturating_sub(grid.page_size)
        };
        if offset >= grid.count {
            return;
        }
        match self.core.sql().page(&self.id, grid.result_id, offset) {
            Ok(rows) => {
                let Some(grid) = self.grid_mut() else { return };
                grid.offset = offset;
                grid.rows = rows;
                self.reset_grid_scroll();
                let Some(grid) = self.grid_mut() else { return };
                grid.selected_row = None;
                grid.details = false;
                grid.expanded = None;
            }
            Err(e) => self.status = e,
        }
        cx.notify();
    }

    fn table(&self) -> Option<&TablePreview> {
        self.tables.get(&self.table_id?)
    }

    pub(super) fn find_table(&self, schema: &str, relation: &str) -> Option<usize> {
        self.tables.iter().find_map(|(id, table)| {
            (table.schema == schema && table.relation == relation).then_some(*id)
        })
    }

    pub(super) fn add_table(&mut self, id: usize, schema: &str, relation: &str) {
        self.tables.insert(id, TablePreview {
            schema: schema.to_owned(),
            relation: relation.to_owned(),
            columns: false,
        });
    }

    pub(super) fn focus_document(&self, table: bool, window: &mut Window, cx: &App) {
        if table {
            self.table_focus.focus(window);
        } else {
            self.editor.read(cx).focus_handle(cx).focus(window);
        }
    }

    pub(super) fn close_table(&mut self, id: usize, cx: &mut Context<Self>) {
        self.tables.remove(&id);
        self.stash.remove(&Some(id));
        if self.phase == Phase::Running && self.run_table == Some(id) {
            // The result may arrive after the request to cancel; release it when the run settles.
            self.cancel(cx);
        } else {
            self.release_table_results(id);
        }
        cx.notify();
    }

    fn document_key(&self, id: Option<usize>) -> String {
        id.map_or_else(|| self.tab_id.clone(), |id| format!("{}:table-{id}", self.tab_id))
    }

    fn release_table_results(&self, id: usize) {
        self.core.sql().discard_document(&self.id, &self.document_key(Some(id)));
    }

    /// Match the Workspace's tab selection before laying out the console.
    fn show_document(&mut self, id: Option<usize>) {
        if self.table_id == id {
            return;
        }
        let results = (std::mem::take(&mut self.results), self.selected);
        if self.table_id.is_none_or(|old| self.tables.contains_key(&old)) {
            self.stash.insert(self.table_id, results);
        }
        self.table_id = id;
        (self.results, self.selected) = self.stash.remove(&id).unwrap_or_default();
        self.reset_grid_scroll();
    }

    /// Reads the first rows of the table in sight again.
    fn refresh_table(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(table) = self.table() else { return };
        let sql = lunport_service::desktop_core::sql::table_preview_sql(&table.schema, &table.relation);
        self.start_batch(vec![(None, sql.into())], window, cx);
    }
}

impl Drop for SqlConsole {
    fn drop(&mut self) {
        if let Some(job) = self.open_task.take() {
            job.abort();
        }
        self.core.sql().close(&self.id);
    }
}

impl Render for SqlConsole {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let table = self.workspace.as_ref().and_then(gpui::WeakEntity::upgrade).and_then(|workspace| {
            let active = workspace.read(cx).layout.active;
            self.tables.contains_key(&active).then_some(active)
        });
        self.show_document(table);
        // A table first selected while the connection is busy reads once it is visible and idle.
        if let Some(table) = table
            && self.phase == Phase::Ready
            && self.results.is_empty()
        {
            let console = cx.weak_entity();
            window.defer(cx, move |window, cx| {
                let _ = console.update(cx, |this, cx| {
                    if this.table_id == Some(table) && this.results.is_empty() {
                        this.refresh_table(window, cx);
                    }
                });
            });
        }
        let theme = cx.theme();
        let (background, border) = (theme.background, theme.border);
        let mut main = div()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .child(self.toolbar(cx))
            .children(self.notice(cx))
            .children(self.banner(cx));
        if let Some(approval) = self.approval.clone() {
            // A question the connection asks stands where the editor and its results are, until it is answered.
            main = main.child(div().flex_1().min_h_0().child(approval));
        } else if let Some(table) = self.table() {
            main = main
                .track_focus(&self.table_focus)
                .on_key_down(cx.listener(Self::table_key_down))
                .child(if table.columns { self.table_columns(table, cx) } else { self.results(cx) });
        } else {
            main = main
                .child(
                    self.editor_element(window, cx)
                        .flex_none()
                        .h(relative(0.38))
                        .min_h(rems(8.))
                        .border_b_1()
                        .border_color(border),
                )
                .child(self.results(cx));
        }
        self.console_element(cx)
            .size_full()
            .flex()
            .bg(background)
            .text_size(rems(0.866667))
            .child(self.explorer_panel(window, cx))
            .child(main)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_a_console_asks_only_when_it_holds_sql_or_runs_a_statement() {
        assert!(!loses_work("", false));
        assert!(!loses_work("  \n\t", false));
        assert!(loses_work("SELECT 1", false));
        assert!(loses_work("", true));
    }
}
