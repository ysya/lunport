//! The console on synthetic data, for the library window's preview documents `workspace-console…`. Nothing connects: each console
//! names a database the library does not have (the preview library's own, behind a `preview-` prefix), so a press on Reconnect fails
//! before it reaches any network, and a Run is answered by the smoke's fixture. The explorer lists the preview library's databases
//! under those names, and a press on one opens another such console.
use super::*;
use crate::workspace::{Source, Workspace};
use gpui::EntityInputHandler;
use gpui_component::RopeExt;
use lunport_service::desktop_core::sql::{
    ColumnNode, ReadOnlyMode, RelationKind, RelationNode, SchemaNode, Truncation,
};

const DRAFT: &str = "SELECT id, customer, total, shipped_at, metadata\nFROM public.orders\nORDER BY id\nLIMIT 50;";
pub(super) const MANY_ORDERS: &str = "SELECT * FROM public.orders\nORDER BY id\nLIMIT 10000;";
const FAILING: &str = "SELECT * FROM public.order_items;";

fn schema() -> SchemaTree {
    let column = |name: &str, type_name: &str, primary_key| ColumnNode {
        name: name.into(),
        type_name: type_name.into(),
        primary_key,
    };
    let relation = |name: &str, kind, columns| RelationNode {
        name: name.into(),
        kind,
        columns,
    };
    SchemaTree {
        truncated: false,
        schemas: vec![
            SchemaNode {
                name: "public".into(),
                relations: vec![
                    relation(
                        "customers",
                        RelationKind::Table,
                        vec![
                            column("id", "int8", true),
                            column("name", "text", false),
                            column("email", "text", false),
                        ],
                    ),
                    relation(
                        "orders",
                        RelationKind::Table,
                        vec![
                            column("id", "int8", true),
                            column("customer", "text", false),
                            column("total", "numeric", false),
                            column("shipped_at", "timestamptz", false),
                            column("metadata", "jsonb", false),
                        ],
                    ),
                    relation(
                        "order_totals",
                        RelationKind::View,
                        vec![column("customer", "text", false), column("total", "numeric", false)],
                    ),
                ],
                functions: Vec::new(),
            },
            SchemaNode {
                name: "sales".into(),
                relations: vec![
                    relation("regions", RelationKind::Table, vec![column("code", "text", true)]),
                    relation(
                        "monthly_revenue",
                        RelationKind::MaterializedView,
                        vec![column("month", "date", false), column("revenue", "numeric", false)],
                    ),
                ],
                functions: Vec::new(),
            },
        ],
    }
}

pub(super) fn rows() -> ConsoleRun {
    let text = |value: &str| Some(value.to_owned());
    let column = |name: &str, type_name: &str| ConsoleColumn {
        name: name.into(),
        type_name: type_name.into(),
    };
    ConsoleRun::Rows {
        result_id: 1,
        columns: vec![
            column("id", "int8"),
            column("customer", "text"),
            column("total", "numeric"),
            column("shipped_at", "timestamptz"),
            column("metadata", "jsonb"),
            column("note", "text"),
        ],
        row_count: 4,
        truncated: None::<Truncation>,
        elapsed_ms: 12,
        first_page: vec![
            vec![
                text("1"),
                text("Acme Retail"),
                text("129.00"),
                text("2027-01-04 09:12:00+00"),
                text(r#"{"external_id":9007199254740993,"flags":{"gift":false}}"#),
                text("Leave at the front desk"),
            ],
            vec![
                text("2"),
                text("Globex"),
                text("58.50"),
                None,
                text(r#"{"channel":"web","items":[{"sku":"A-100","quantity":2},{"sku":"B-205","quantity":1}]}"#),
                text(""),
            ],
            vec![
                text("3"),
                text("Initech"),
                text("1042.75"),
                text("2027-01-05 14:30:00+00"),
                None,
                None,
            ],
            vec![
                text("4"),
                text("Umbrella"),
                text("0.00"),
                None,
                text("{}"),
                text("Gift wrap"),
            ],
        ],
    }
}

/// A retained result of fifty pages under twelve columns.
pub(super) fn many_rows() -> ConsoleRun {
    let names = [
        "id", "customer", "total", "currency", "status", "channel", "region", "shipped_at", "delivered_at", "carrier",
        "tracking", "note",
    ];
    let columns = names
        .iter()
        .map(|name| ConsoleColumn {
            name: (*name).into(),
            type_name: if *name == "id" { "int8" } else { "text" }.into(),
        })
        .collect();
    ConsoleRun::Rows {
        result_id: 2,
        columns,
        row_count: 10_000,
        truncated: None,
        elapsed_ms: 18,
        first_page: orders_page(0),
    }
}

pub(super) fn orders_page(offset: u32) -> Vec<Vec<Option<String>>> {
    let customers = ["Acme Retail", "Globex", "Initech", "Umbrella", "Hooli", "Stark Industries"];
    (offset + 1..=(offset + 200).min(10_000))
        .map(|id| {
            let text = |value: String| Some(value);
            vec![
                text(id.to_string()),
                text(customers[id as usize % customers.len()].into()),
                text(format!("{}.{:02}", 20 + id * 7, id % 100)),
                text("EUR".into()),
                text(if id % 3 == 0 { "delivered" } else { "shipped" }.into()),
                text(if id % 2 == 0 { "web" } else { "store" }.into()),
                text("eu-west".into()),
                text(format!("2027-01-{:02} 09:{:02}:00+00", 1 + id % 28, id % 60)),
                (id % 3 == 0).then(|| format!("2027-02-{:02} 14:00:00+00", 1 + id % 28)),
                text("Parcel Express".into()),
                text(format!("PX-{:08}", id * 7919)),
                text("Leave at the front desk".into()),
            ]
        })
        .collect()
}

/// The name a preview console gives the preview library's database `id`: Orders is the first console's, the others are prefixed.
fn preview_id(id: &str, name: &str) -> String {
    if name == "Orders" { "preview-console".into() } else { format!("preview-{id}") }
}

/// The saved database a preview console stands for, as the library lists it.
fn preview_record(core: &Arc<DesktopCore>, database: &str) -> Option<Record> {
    core.sql().database_views().ok()?.into_iter().find_map(|view| {
        (preview_id(&view.database.id, &view.database.name) == database).then(|| Record {
            environment: view.environment,
            database: view.database,
            via: None,
        })
    })
}

/// A console of `database` in the Workspace, open and idle on the synthetic schema.
fn preview_console(
    workspace: &mut Workspace,
    database: &str,
    window: &mut Window,
    cx: &mut Context<Workspace>,
) -> Option<(usize, String, Entity<SqlConsole>)> {
    let Source::Owned { core, runtime } = &workspace.source else {
        return None;
    };
    let (core, runtime) = (core.clone(), runtime.clone());
    let id = workspace.next_id;
    workspace.next_id += 1;
    let record = preview_record(&core, database);
    let name = record.as_ref().map_or_else(|| "Database".to_owned(), |r| r.database.name.clone());
    let listing = explorer::read_listing(&core).ok().map(|listing| {
        listing
            .into_iter()
            .map(|mut entry| {
                entry.id = preview_id(&entry.id, &entry.name);
                entry
            })
            .collect()
    });
    let database = database.to_owned();
    let document = cx.new(|cx| {
        let mut view = SqlConsole::disconnected(core, runtime, database, format!("workspace-{id}"), window, cx);
        if let Some(listing) = listing {
            view.explorer.update(cx, |explorer, _| explorer.listed = explorer::Listed::Ready(listing));
        }
        view.fixture = Some(Arc::new(smoke::Fixture::default()));
        let server = record.as_ref().is_some_and(|r| r.database.server.is_some());
        view.record = record;
        view.opened = Some(ConsoleOpened {
            read_only: if server { ReadOnlyMode::Transaction } else { ReadOnlyMode::Locked },
            user: if server { "app" } else { "frank@example.com" }.into(),
            server_version: "16.4".into(),
            tls: server.then_some(lunport_service::desktop_core::sql::TlsState::Verified),
        });
        view.phase = Phase::Ready;
        let tree = schema();
        let mut open = tree::first_open(&tree);
        open.insert("relation\0public\0orders".to_owned());
        view.tree_open = Some(open);
        view.names.set(Some(tree.clone()));
        view.schema = Some(tree);
        view
    });
    Some((id, name, document))
}

/// Opens a preview console of the preview library's database `database`, as a press on it in the explorer asks.
pub(in super::super) fn preview_database(
    workspace: &mut Workspace,
    database: &str,
    window: &mut Window,
    cx: &mut Context<Workspace>,
) {
    if let Some((id, name, document)) = preview_console(workspace, database, window, cx) {
        workspace.attach_console(id, name, document, window, cx);
    }
}

/// Opens a console tab in the state `state` names: `console`, `console-results`, `console-error`, `console-running`,
/// `console-record`, `console-scrolled` (a long, wide result scrolled down and sideways), `console-sources` (a second console open,
/// still connecting), `console-table` (the orders table in its own tab), `console-table-columns` (its columns),
/// `console-table-loading` (its rows still being read), `console-lock` (the read-only lock turned down, with the choice to open
/// without it), `console-ended` (the session ended, with Reconnect) or `console-completion` and `console-completion-edge`.
pub(in super::super) fn preview(
    workspace: &mut Workspace,
    state: &str,
    window: &mut Window,
    cx: &mut Context<Workspace>,
) {
    let Some((id, name, document)) = preview_console(workspace, "preview-console", window, cx) else {
        return;
    };
    let state = state.to_owned();
    document.update(cx, |view, cx| {
        let draft = if state == "console-scrolled" { MANY_ORDERS } else { DRAFT };
        view.editor.update(cx, |editor, cx| editor.set_value(draft, window, cx));
        let answered = |sql: &str| {
            let mut tab = ResultTab::pending(sql.into(), Some(0));
            tab.answer(Ok(rows()));
            tab
        };
        match state.as_str() {
            "console-results" => view.results = vec![answered(DRAFT)],
            "console-scrolled" => {
                let mut tab = ResultTab::pending(MANY_ORDERS.into(), Some(0));
                tab.answer(Ok(many_rows()));
                view.results = vec![tab];
                let grid = view.grid().unwrap();
                grid.columns_scroll.set_offset(gpui::point(gpui::px(-240.), gpui::px(0.)));
                grid.rows_scroll.scroll_to_item_strict(12, gpui::ScrollStrategy::Top);
            }
            "console-record" => {
                view.results = vec![answered(DRAFT)];
                if let Some(grid) = view.grid_mut() {
                    grid.selected_row = Some(1);
                    grid.details = true;
                }
            }
            "console-error" => {
                let mut failed = ResultTab::pending(FAILING.into(), None);
                failed.answer(Ok(ConsoleRun::Failed {
                    message: "relation \"public.order_items\" does not exist".into(),
                    sqlstate: Some("42P01".into()),
                    position: Some(15),
                    elapsed_ms: 3,
                }));
                view.results = vec![answered(DRAFT), failed];
                view.selected = 1;
            }
            "console-table" | "console-table-columns" | "console-table-loading" => {
                view.results = vec![answered(DRAFT)];
            }
            "console-lock" => {
                // The instance turned down the read-only lock, and the console asks whether to open without it.
                view.phase = Phase::LockConfirmation;
                view.opened = None;
                view.schema = None;
                view.status = "This instance does not support Cloud SQL's read-only lock.".into();
            }
            "console-ended" => {
                view.results = vec![answered(DRAFT)];
                view.phase = Phase::Closed;
                view.opened = None;
                view.status = "The connection ended. Reconnect to go on.".into();
            }
            "console-running" => {
                view.results = vec![answered(DRAFT), ResultTab::pending(FAILING.into(), None)];
                view.phase = Phase::Running;
                view.cancel_request = Some(watch::channel(0).0);
            }
            _ => {}
        }
    });
    workspace.attach_console(id, name, document.clone(), window, cx);
    if matches!(state.as_str(), "console-table" | "console-table-columns" | "console-table-loading")
        && let Some(table) = workspace.open_console_table(id, "public", "orders", window, cx)
    {
        document.update(cx, |view, _| {
            let sql = lunport_service::desktop_core::sql::table_preview_sql("public", "orders");
            let mut result = ResultTab::pending(sql.into(), None);
            if state == "console-table-loading" {
                view.phase = Phase::Running;
                view.cancel_request = Some(watch::channel(0).0);
                view.run_table = Some(table);
            } else {
                result.answer(Ok(rows()));
            }
            view.tables.get_mut(&table).expect("created table").columns = state == "console-table-columns";
            view.stash.insert(Some(table), (vec![result], 0));
        });
    }
    if state == "console-sources" {
        // A second console, still connecting, whose database the first console's explorer shows open beneath its own.
        if let Some((other, name, warehouse)) = preview_console(workspace, "preview-00000000000000d3", window, cx) {
            warehouse.update(cx, |view, _| {
                view.phase = Phase::Connecting;
                view.opened = None;
                view.schema = None;
                view.status = "Connecting…".into();
            });
            workspace.attach_console(other, name, warehouse, window, cx);
            workspace.select(id, window, cx);
        }
    }
    if matches!(state.as_str(), "console-completion" | "console-completion-edge") {
        let edge = state == "console-completion-edge";
        let editor = document.read(cx).editor.clone();
        window
            .spawn(cx, async move |cx| {
                crate::workspace::smoke::next_frame(cx).await;
                let _ = cx.update(|window, cx| {
                    editor.update(cx, |input, cx| {
                        let query = "SELECT * FROM public.";
                        let text = if edge {
                            let rem = window.rem_size();
                            let digit = window.text_system().shape_line(
                                "0".into(),
                                rems(0.833333).to_pixels(rem),
                                &[gpui::TextRun {
                                    len: 1,
                                    font: gpui::font(crate::ui::mono(cx)),
                                    color: gpui::black(),
                                    background_color: None,
                                    underline: None,
                                    strikethrough: None,
                                }],
                                None,
                            ).width;
                            let available = window.viewport_size().width - rems(23.).to_pixels(rem);
                            let columns = (f32::from(available) / f32::from(digit)).floor() as usize;
                            format!("{}{query}", " ".repeat(columns.saturating_sub(query.len())))
                        } else {
                            query.to_owned()
                        };
                        let cursor = text.len();
                        input.set_value(text, window, cx);
                        input.set_cursor_position(input.text().offset_to_position(cursor), window, cx);
                        input.focus(window, cx);
                    });
                });
                crate::workspace::smoke::next_frame(cx).await;
                let _ = cx.update(|window, cx| {
                    editor.update(cx, |input, cx| input.replace_text_in_range(None, "o", window, cx));
                });
            })
            .detach();
    }
}
