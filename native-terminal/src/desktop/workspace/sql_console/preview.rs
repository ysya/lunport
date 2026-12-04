//! The console on synthetic data, for the library window's preview documents `workspace-console…`. Nothing connects: the console
//! names a database the library does not have, so a press on Reconnect fails before it reaches any network, and a Run is answered
//! by the smoke's fixture.
use super::*;
use crate::workspace::{Source, Workspace};
use gpui::EntityInputHandler;
use gpui_component::RopeExt;
use lunport_service::desktop_core::sql::{
    ColumnNode, ReadOnlyMode, RelationKind, RelationNode, SchemaNode, Truncation,
};

const DRAFT: &str = "SELECT id, customer, total, shipped_at, metadata\nFROM public.orders\nORDER BY id\nLIMIT 50;";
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

fn rows() -> ConsoleRun {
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

/// A result too long and too wide for the grid: 60 orders under twelve columns.
fn many_rows() -> ConsoleRun {
    let customers = ["Acme Retail", "Globex", "Initech", "Umbrella", "Hooli", "Stark Industries"];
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
    let first_page = (1..=60u32)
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
        .collect();
    ConsoleRun::Rows {
        result_id: 2,
        columns,
        row_count: 60,
        truncated: None,
        elapsed_ms: 18,
        first_page,
    }
}

/// Opens a console tab in the state `state` names: `console`, `console-results`, `console-error`, `console-running`,
/// `console-record`, `console-scrolled` (a long, wide result scrolled down and sideways) or `console-completion`.
pub(in super::super) fn preview(
    workspace: &mut Workspace,
    state: &str,
    window: &mut Window,
    cx: &mut Context<Workspace>,
) {
    let Source::Owned { core, runtime } = &workspace.source else {
        return;
    };
    let (core, runtime) = (core.clone(), runtime.clone());
    let id = workspace.next_id;
    workspace.next_id += 1;
    // The preview library's Orders database gives the connection details their words; the console itself names none.
    let record = core.sql().database_views().ok().and_then(|views| {
        views
            .into_iter()
            .find(|view| view.database.name == "Orders")
            .map(|view| Record {
                environment: view.environment,
                database: view.database,
                via: None,
            })
    });
    let state = state.to_owned();
    let document = cx.new(|cx| {
        let mut view = SqlConsole::disconnected(
            core,
            runtime,
            "preview-console".into(),
            format!("workspace-{id}"),
            window,
            cx,
        );
        view.fixture = Some(Arc::new(smoke::Fixture::default()));
        view.record = record;
        view.opened = Some(ConsoleOpened {
            read_only: ReadOnlyMode::Locked,
            user: "frank@example.com".into(),
            server_version: "16.4".into(),
            tls: None,
        });
        view.phase = Phase::Ready;
        let tree = schema();
        let mut open = tree::first_open(&tree);
        open.insert(format!("relation\0public\0orders"));
        view.tree_open = Some(open);
        view.names.set(Some(tree.clone()));
        view.schema = Some(tree);
        view.editor
            .update(cx, |editor, cx| editor.set_value(DRAFT, window, cx));
        let answered = |sql: &str| {
            let mut tab = ResultTab::pending(sql.into(), Some(0));
            tab.answer(Ok(rows()));
            tab
        };
        match state.as_str() {
            "console-results" => view.results = vec![answered(DRAFT)],
            "console-scrolled" => {
                let mut tab = ResultTab::pending(DRAFT.into(), Some(0));
                tab.answer(Ok(many_rows()));
                view.results = vec![tab];
                view.grid_scroll.set_offset(gpui::point(gpui::px(-240.), gpui::px(0.)));
                view.grid_rows_scroll.set_offset(gpui::point(gpui::px(0.), gpui::px(-300.)));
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
            "console-running" => {
                view.results = vec![answered(DRAFT), ResultTab::pending(FAILING.into(), None)];
                view.phase = Phase::Running;
                view.cancel_request = Some(watch::channel(0).0);
                view.status = "Running 2 of 2…".into();
            }
            _ => {}
        }
        view
    });
    workspace.attach_console(id, "Orders · SQL".into(), document.clone(), window, cx);
    if state == "console-completion" {
        let editor = document.read(cx).editor.clone();
        window
            .spawn(cx, async move |cx| {
                crate::workspace::smoke::next_frame(cx).await;
                let _ = cx.update(|window, cx| {
                    editor.update(cx, |input, cx| {
                        let text = "SELECT * FROM public.";
                        input.set_value(text, window, cx);
                        input.set_cursor_position(input.text().offset_to_position(text.len()), window, cx);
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
