//! A direct PostgreSQL console backed by the workspace's owned session.
use gpui::{ClipboardItem, Context, ElementId, Entity, Window, div, prelude::*, px};
use gpui_component::{
    button::Button,
    input::{Input, InputState},
};
use lunport_service::desktop_core::{
    DesktopCore,
    sql::{
        ConsoleColumn, ConsoleRun, ExportFormat, ReadOnlyMode, SchemaTree, SqlOpen, SqlRequest,
        TlsState,
    },
};
use std::sync::Arc;
use tokio::runtime::Handle;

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
    password: Entity<InputState>,
    phase: Phase,
    approval: Option<Entity<crate::approval::ApprovalView>>,
    prompt_task: Option<gpui::Task<()>>,
    connection_info: Option<String>,
    status: String,
    grid: Option<Grid>,
    catalog: Vec<CatalogRow>,
    open_task: Option<tokio::task::AbortHandle>,
    generation: u64,
}

impl SqlConsole {
    pub(super) fn working(&self) -> bool {
        matches!(self.phase, Phase::Connecting | Phase::Running | Phase::Schema)
    }

    pub(super) fn new(
        core: Arc<DesktopCore>,
        runtime: Handle,
        database_id: String,
        console_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let editor = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .rows(4)
                .placeholder("Enter a SQL statement")
        });
        let password = Self::password_field(window, cx);
        let mut this = Self {
            core,
            runtime,
            database: database_id,
            tab_id: console_id,
            id: String::new(),
            editor,
            password,
            phase: Phase::Connecting,
            approval: None,
            prompt_task: None,
            connection_info: None,
            status: String::new(),
            grid: None,
            catalog: Vec::new(),
            open_task: None,
            generation: 0,
        };
        this.connect(SqlRequest::Connect, cx);
        this
    }

    fn password_field(window: &mut Window, cx: &mut Context<Self>) -> Entity<InputState> {
        cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("Database password")
        })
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
        self.phase = Phase::Connecting;
        self.status = "Connecting…".into();
        self.connection_info = None;
        self.approval = None;
        self.grid = None;
        self.catalog.clear();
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
                        this.status = format!("{message} Lunport can set default_transaction_read_only, which a statement in this session could turn off.");
                    }
                    Ok((SqlOpen::Opened(opened), ended)) => {
                        this.phase = Phase::Ready;
                        let transport = match opened.tls {
                            Some(TlsState::Verified) => " · Verified TLS",
                            Some(TlsState::Unverified) => " · TLS (certificate unverified)",
                            Some(TlsState::Plain) => " · Unencrypted",
                            None => "",
                        };
                        let mode = match opened.read_only {
                            ReadOnlyMode::Locked => "Read-only (locked)",
                            ReadOnlyMode::NotLocked => "Read-only (not locked)",
                            ReadOnlyMode::Transaction => "Read-only transaction",
                        };
                        this.connection_info = Some(format!("PostgreSQL {} · {} · {mode}{transport}", opened.server_version, opened.user.escape_debug()));
                        this.status.clear();
                        watch = ended;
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
                        this.connection_info = None;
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
        self.prompt_task = None;
        self.approval = None;
        self.connection_info = None;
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

    fn run(&mut self, cx: &mut Context<Self>) {
        let sql = self.editor.read(cx).value().to_string();
        self.run_statement(sql, cx);
    }

    fn run_statement(&mut self, sql: String, cx: &mut Context<Self>) {
        if self.phase != Phase::Ready || sql.trim().is_empty() {
            return;
        }
        self.phase = Phase::Running;
        self.status = "Running…".into();
        self.grid = None;
        let (core, id, generation) = (self.core.clone(), self.id.clone(), self.generation);
        let job = self
            .runtime
            .spawn(async move { core.sql().run(&id, &sql).await });
        cx.spawn(async move |view, cx| {
            let answer = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = view.update(cx, |this, cx| {
                if this.generation != generation || this.phase != Phase::Running {
                    return;
                }
                this.phase = Phase::Ready;
                this.status = match answer {
                    Ok(ConsoleRun::Rows {
                        columns,
                        first_page,
                        result_id,
                        row_count,
                        truncated,
                        elapsed_ms,
                    }) => {
                        this.grid = Some(Grid {
                            columns,
                            page_size: first_page.len() as u32,
                            first_column: 0,
                            selected_row: None,
                            rows: first_page,
                            result_id,
                            count: row_count,
                            offset: 0,
                        });
                        let limit = if truncated.is_some() {
                            " · Result truncated"
                        } else {
                            ""
                        };
                        format!("{row_count} rows · {elapsed_ms} ms{limit}")
                    }
                    Ok(ConsoleRun::Done {
                        command_tag,
                        elapsed_ms,
                    }) => format!("{command_tag} · {elapsed_ms} ms"),
                    Ok(ConsoleRun::Failed {
                        message, sqlstate, ..
                    }) => match sqlstate {
                        Some(code) => format!("{code} · {message}"),
                        None => message,
                    },
                    Ok(ConsoleRun::Canceled { elapsed_ms }) => {
                        format!("Canceled · {elapsed_ms} ms")
                    }
                    Err(e) => e,
                };
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn displayed(&self, generation: u64, result: u32) -> bool {
        self.generation == generation
            && self.phase == Phase::Ready
            && self
                .grid
                .as_ref()
                .is_some_and(|grid| grid.result_id == result)
    }

    fn export(&mut self, format: ExportFormat, cx: &mut Context<Self>) {
        let Some(result) = self.grid.as_ref().map(|grid| grid.result_id) else {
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
        let name = match format {
            ExportFormat::Csv => "result.csv",
            ExportFormat::Json => "result.json",
        };
        let directory = std::env::home_dir().unwrap_or_else(|| ".".into());
        let destination = cx.prompt_for_new_path(&directory, Some(name));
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
                        this.status = answer.map_or_else(|e| e, |_| "Result exported.".to_owned());
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    fn cancel(&mut self, cx: &mut Context<Self>) {
        let (core, id, generation) = (self.core.clone(), self.id.clone(), self.generation);
        let job = self
            .runtime
            .spawn(async move { core.sql().cancel(&id).await });
        cx.spawn(async move |view, cx| {
            if let Err(e) = job.await.map_err(|e| e.to_string()).and_then(|r| r) {
                let _ = view.update(cx, |this, cx| {
                    if this.generation == generation && this.phase == Phase::Running {
                        this.status = e;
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
        self.status = "Reading schema…".into();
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
                this.status = match result {
                    Ok(schema) => {
                        let count = schema.schemas.len();
                        let limit = if schema.truncated {
                            " · Catalog truncated"
                        } else {
                            ""
                        };
                        this.catalog = schema_lines(schema);
                        format!("{count} schemas{limit}")
                    }
                    Err(e) => e,
                };
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn page(&mut self, forward: bool, cx: &mut Context<Self>) {
        let Some(grid) = self.grid.as_mut() else {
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
                grid.offset = offset;
                grid.rows = rows;
                grid.selected_row = None;
            }
            Err(e) => self.status = e,
        }
        cx.notify();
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
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let button = |id, label| Button::new(id).compact().label(label);
        let mut bar = div().flex().items_center().flex_wrap().gap_2();
        match self.phase {
            Phase::Ready => {
                bar = bar
                    .child(
                        button("run-sql", "Run")
                            .on_click(cx.listener(|this, _, _, cx| this.run(cx))),
                    )
                    .child(
                        button("sql-schema", "Schema")
                            .on_click(cx.listener(|this, _, _, cx| this.read_schema(cx))),
                    );
            }
            Phase::Password => {
                bar = bar
                    .child(
                        div()
                            .w(px(250.))
                            .child(crate::approval::secret_input(&self.password)),
                    )
                    .child(
                        button("submit-password", "Connect")
                            .on_click(cx.listener(|this, _, w, cx| this.submit_password(w, cx))),
                    );
            }
            Phase::LockConfirmation => {
                bar = bar
                    .child(
                        button("confirm-unlocked-sql", "Open read-only (not locked)").on_click(
                            cx.listener(|this, _, _, cx| {
                                if this.phase == Phase::LockConfirmation {
                                    this.connect(SqlRequest::WithoutLock, cx);
                                }
                            }),
                        ),
                    )
                    .child(
                        button("decline-unlocked-sql", "Close").on_click(cx.listener(
                            |this, _, window, cx| {
                                this.disconnect(window, cx);
                                cx.emit(Closed);
                            },
                        )),
                    );
            }
            Phase::Running => {
                bar = bar.child(
                    button("cancel-sql", "Cancel query")
                        .on_click(cx.listener(|this, _, _, cx| this.cancel(cx))),
                )
            }
            Phase::Closed => {
                bar =
                    bar.child(button("reopen-sql", "Reconnect").on_click(
                        cx.listener(|this, _, _, cx| this.connect(SqlRequest::Connect, cx)),
                    ))
            }
            _ => {}
        }
        if !matches!(self.phase, Phase::Closed | Phase::LockConfirmation) {
            bar = bar.child(
                button("close-sql", "Disconnect")
                    .on_click(cx.listener(|this, _, window, cx| this.disconnect(window, cx))),
            );
        }
        let mut body = div()
            .flex()
            .flex_col()
            .size_full()
            .gap_2()
            .p_3()
            .when_some(self.connection_info.clone(), |view, text| view.child(text))
            .when_some(self.approval.clone(), |view, approval| view.child(approval))
            .child(Input::new(&self.editor))
            .child(bar)
            .child(div().text_sm().child(self.status.clone()));
        if let Some(grid) = &self.grid {
            let mut controls = div().flex().flex_wrap().items_center().gap_2();
            if self.phase == Phase::Ready {
                controls =
                    controls
                        .child(button("export-csv", "Export CSV").on_click(
                            cx.listener(|this, _, _, cx| this.export(ExportFormat::Csv, cx)),
                        ))
                        .child(button("export-json", "Export JSON").on_click(
                            cx.listener(|this, _, _, cx| this.export(ExportFormat::Json, cx)),
                        ));
            }
            if grid.offset > 0 {
                controls = controls.child(
                    button("prev-rows", "Previous")
                        .on_click(cx.listener(|this, _, _, cx| this.page(false, cx))),
                );
            }
            if grid.offset + (grid.rows.len() as u32) < grid.count {
                controls = controls.child(
                    button("next-rows", "Next")
                        .on_click(cx.listener(|this, _, _, cx| this.page(true, cx))),
                );
            }
            if grid.count > 0 {
                controls = controls.child(format!(
                    "Rows {}–{} of {}",
                    grid.offset + 1,
                    grid.offset + grid.rows.len() as u32,
                    grid.count
                ));
            }
            let cell = |value: String| {
                div()
                    .w(px(150.))
                    .flex_shrink_0()
                    .truncate()
                    .px_2()
                    .child(value)
            };
            let headings = div()
                .flex()
                .child(div().w(px(56.)).flex_shrink_0().child("Row"))
                .children(
                    grid.columns
                        .iter()
                        .skip(grid.first_column)
                        .take(32)
                        .map(|c| cell(c.name.escape_debug().to_string())),
                );
            let mut result = div()
                .id("sql-results")
                .flex_1()
                .min_h_0()
                .overflow_scroll()
                .child(headings);
            let displayed_page = (grid.result_id, grid.offset);
            for (index, row) in grid.rows.iter().enumerate() {
                result = result.child(
                    div()
                        .flex()
                        .child(
                            Button::new(ElementId::NamedInteger(
                                "inspect-row".into(),
                                index as u64,
                            ))
                            .compact()
                            .w(px(56.))
                            .label((grid.offset as usize + index + 1).to_string())
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    if let Some(grid) = this
                                        .grid
                                        .as_mut()
                                        .filter(|g| (g.result_id, g.offset) == displayed_page)
                                    {
                                        grid.selected_row = if grid.selected_row == Some(index) {
                                            None
                                        } else {
                                            Some(index)
                                        };
                                    }
                                    cx.notify();
                                },
                            )),
                        )
                        .children(row.iter().skip(grid.first_column).take(32).map(|v| {
                            cell(
                                v.as_deref()
                                    .unwrap_or("NULL")
                                    .chars()
                                    .take(512)
                                    .flat_map(char::escape_debug)
                                    .collect(),
                            )
                        })),
                );
            }
            if let Some((index, row)) = grid
                .selected_row
                .and_then(|i| grid.rows.get(i).map(|r| (i, r)))
            {
                let mut detail = div()
                    .id("record-details")
                    .max_h(px(220.))
                    .overflow_y_scroll()
                    .child(format!("Record {}", grid.offset as usize + index + 1));
                for (column, (name, value)) in grid.columns.iter().zip(row).enumerate() {
                    let mut field = div().flex().items_start().gap_2().child(format!(
                        "{} · {}",
                        name.name.escape_debug(),
                        name.type_name.escape_debug()
                    ));
                    if let Some(value) = value {
                        field = field.child(
                            Button::new(ElementId::NamedInteger(
                                "copy-field".into(),
                                column as u64,
                            ))
                            .compact()
                            .label("Copy")
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    if let Some(Some(value)) = this
                                        .grid
                                        .as_ref()
                                        .filter(|g| (g.result_id, g.offset) == displayed_page)
                                        .and_then(|g| g.rows.get(index))
                                        .and_then(|r| r.get(column))
                                    {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            value.clone(),
                                        ));
                                    }
                                },
                            )),
                        );
                    }
                    detail = detail.child(field).child(
                        value
                            .as_deref()
                            .unwrap_or("NULL")
                            .escape_debug()
                            .to_string(),
                    );
                }
                body = body.child(detail);
            }
            if grid.columns.len() > 32 {
                controls = controls.child(format!(
                    "Columns {}–{} of {}",
                    grid.first_column + 1,
                    (grid.first_column + 32).min(grid.columns.len()),
                    grid.columns.len()
                ));
                if grid.first_column > 0 {
                    controls =
                        controls.child(button("earlier-columns", "Earlier columns").on_click(
                            cx.listener(|this, _, _, cx| {
                                if let Some(grid) = &mut this.grid {
                                    grid.first_column = grid.first_column.saturating_sub(32);
                                }
                                cx.notify();
                            }),
                        ));
                }
                if grid.first_column + 32 < grid.columns.len() {
                    controls = controls.child(button("later-columns", "Later columns").on_click(
                        cx.listener(|this, _, _, cx| {
                            if let Some(grid) = &mut this.grid {
                                grid.first_column += 32;
                            }
                            cx.notify();
                        }),
                    ));
                }
            }
            body = body.child(controls).child(result);
        }
        if !self.catalog.is_empty() {
            body = body.child(
                gpui::uniform_list(
                    "sql-schema-list",
                    self.catalog.len(),
                    cx.processor(|this, range: std::ops::Range<usize>, _, cx| {
                        range
                            .filter_map(|index| {
                                let row = this.catalog.get(index)?;
                                let mut line = div().h(px(28.)).flex().items_center().gap_2();
                                if row.preview.is_some() && this.phase == Phase::Ready {
                                    line =
                                        line.child(
                                            Button::new(ElementId::NamedInteger(
                                                "preview-relation".into(),
                                                index as u64,
                                            ))
                                            .compact()
                                            .label("Preview")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if let Some(sql) = this
                                                    .catalog
                                                    .get(index)
                                                    .and_then(|row| row.preview.clone())
                                                {
                                                    this.run_statement(sql, cx);
                                                }
                                            })),
                                        );
                                }
                                Some(line.child(div().truncate().child(row.label.clone())))
                            })
                            .collect::<Vec<_>>()
                    }),
                )
                .flex_1()
                .min_h_0(),
            );
        }
        body
    }
}

struct CatalogRow {
    label: String,
    preview: Option<String>,
}

fn schema_lines(schema: SchemaTree) -> Vec<CatalogRow> {
    let text = |label| CatalogRow {
        label,
        preview: None,
    };
    let mut lines = Vec::new();
    for node in schema.schemas {
        lines.push(text(node.name.escape_debug().to_string()));
        for table in node.relations {
            lines.push(CatalogRow {
                label: format!("   {}", table.name.escape_debug()),
                preview: Some(lunport_service::desktop_core::sql::table_preview_sql(
                    &node.name,
                    &table.name,
                )),
            });
            for column in table.columns {
                let key = if column.primary_key {
                    " · primary key"
                } else {
                    ""
                };
                lines.push(text(format!(
                    "       {}  {}{key}",
                    column.name.escape_debug(),
                    column.type_name.escape_debug()
                )));
            }
        }
        for function in node.functions {
            lines.push(text(format!(
                "   {}({})",
                function.name.escape_debug(),
                function.arguments.escape_debug()
            )));
        }
    }
    lines
}
