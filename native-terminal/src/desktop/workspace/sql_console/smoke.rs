//! Dispatch real editor keystrokes inside a workspace tab. Only query replies are synthetic.
use super::*;
use crate::workspace::{
    Content, Source, Workspace,
    smoke::{next_frame, press},
};
use gpui::{App, AsyncWindowContext, EntityInputHandler, Focusable, WeakEntity};
use gpui_component::RopeExt;
use std::{
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::{Duration, Instant},
};
use tokio::sync::Notify;

const SCRIPT: &str = "SELECT '🐟';\nSELECT 20;\nSELECT 3;";
const SLOW: &str = "SELECT pg_sleep(10);";
const SLOW_TABLE: &str = "slow_orders";

#[derive(Default)]
pub(super) struct Fixture {
    result_id: AtomicU32,
    sleeping: AtomicBool,
    cancel: Notify,
    fail_cancel: AtomicBool,
}

impl Fixture {
    pub(super) async fn execute(
        &self,
        statements: Vec<Arc<str>>,
        requests: watch::Receiver<u64>,
        events: async_channel::Sender<batch::Event>,
    ) {
        let slow_table = lunport_service::desktop_core::sql::table_preview_sql("public", SLOW_TABLE);
        batch::execute(
            statements,
            |sql, _| {
                let slow = sql.as_ref() == SLOW || sql.as_ref() == slow_table;
                async move {
                    if slow {
                        self.sleeping.store(true, Ordering::Release);
                        self.cancel.notified().await;
                        self.sleeping.store(false, Ordering::Release);
                        return Ok(ConsoleRun::Canceled { elapsed_ms: 1 });
                    }
                    let value = match sql.as_ref() {
                        "SELECT '🐟';" => "🐟",
                        "SELECT 20;" => "20",
                        "SELECT 3;" => "3",
                        "SELECT 2" => "2",
                        #[cfg(debug_assertions)]
                        super::preview::MANY_ORDERS => return Ok(super::preview::many_rows()),
                        #[cfg(debug_assertions)]
                        statement if statement == lunport_service::desktop_core::sql::table_preview_sql("public", "orders") => {
                            return Ok(super::preview::rows());
                        }
                        other => return Err(format!("Unexpected fixture statement {other}")),
                    };
                    Ok(ConsoleRun::Rows {
                        result_id: self.result_id.fetch_add(1, Ordering::Relaxed),
                        columns: vec![ConsoleColumn {
                            name: "value".into(),
                            type_name: "text".into(),
                        }],
                        row_count: 1,
                        truncated: None,
                        elapsed_ms: 1,
                        first_page: vec![vec![Some(value.into())]],
                    })
                }
            },
            || async {
                self.cancel.notify_one();
                if self.fail_cancel.swap(false, Ordering::AcqRel) {
                    return Err("Cancellation failed in the fixture.".into());
                }
                Ok(())
            },
            requests,
            events,
        )
        .await;
    }
}

async fn until(check: impl Fn(&App) -> bool, cx: &mut AsyncWindowContext) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cx.update(|_, cx| check(cx)).unwrap() {
        assert!(
            Instant::now() < deadline,
            "SQL smoke timed out waiting for the statement"
        );
        cx.background_executor()
            .timer(Duration::from_millis(12))
            .await;
    }
}

async fn expect_run(
    key: &str,
    document: &Entity<SqlConsole>,
    expected: &[(&str, &str)],
    cx: &mut AsyncWindowContext,
) {
    press(key, cx).await;
    until(|cx| document.read(cx).phase == Phase::Ready, cx).await;
    document
        .read_with(cx, |view, _| {
            assert_eq!(view.results.len(), expected.len());
            for (result, (sql, value)) in view.results.iter().zip(expected) {
                assert_eq!(&*result.sql, *sql);
                let grid = result.grid.as_ref().expect("result has no rows");
                assert_eq!(grid.columns[0].name, "value");
                assert_eq!(grid.rows[0][0].as_deref(), Some(*value));
            }
        })
        .unwrap();
}

/// Type into the editor after `text` and wait until it holds `expected`.
async fn typed(
    editor: &Entity<InputState>,
    text: &str,
    keys: &[&str],
    expected: &str,
    cx: &mut AsyncWindowContext,
) {
    cx.update(|window, cx| {
        editor.update(cx, |input, cx| {
            input.set_value(text.to_owned(), window, cx);
            input.set_cursor_position(input.text().offset_to_position(text.len()), window, cx);
            input.focus(window, cx);
        });
    })
    .unwrap();
    next_frame(cx).await;
    for key in keys {
        press(key, cx).await;
    }
    until(|cx| editor.read(cx).value() == expected, cx).await;
}

/// The completion list follows the schema the console has read. Enter takes its first entry, and Escape closes it without
/// reaching the text.
async fn complete(
    document: &Entity<SqlConsole>,
    editor: &Entity<InputState>,
    cx: &mut AsyncWindowContext,
) {
    use lunport_service::desktop_core::sql::{
        ColumnNode, RelationKind, RelationNode, SchemaNode, SchemaTree,
    };
    let column = |name: &str, type_name: &str| ColumnNode {
        name: name.into(),
        type_name: type_name.into(),
        primary_key: false,
    };
    let schema = SchemaTree {
        truncated: false,
        schemas: vec![SchemaNode {
            name: "public".into(),
            functions: Vec::new(),
            relations: vec![RelationNode {
                name: "orders".into(),
                kind: RelationKind::Table,
                columns: vec![column("id", "bigint"), column("Order Total", "numeric")],
            }],
        }],
    };
    document
        .update(cx, |view, _| view.names.set(Some(schema)))
        .unwrap();
    typed(editor, "sel", &["e", "enter"], "SELECT", cx).await;
    typed(
        editor,
        "SELECT * FROM public.",
        &["o", "enter"],
        "SELECT * FROM public.orders",
        cx,
    )
    .await;
    typed(
        editor,
        "SELECT o. FROM orders o",
        &[],
        "SELECT o. FROM orders o",
        cx,
    )
    .await;
    cx.update(|window, cx| {
        editor.update(cx, |input, cx| {
            input.set_cursor_position(input.text().offset_to_position("SELECT o.".len()), window, cx);
        });
    })
    .unwrap();
    for key in ["shift-o", "enter"] {
        press(key, cx).await;
    }
    until(
        |cx| editor.read(cx).value() == "SELECT o.\"Order Total\" FROM orders o",
        cx,
    )
    .await;
    // Escape closes the list; Enter then breaks the line as it does without one.
    typed(editor, "SELECT ", &["f", "escape", "enter"], "SELECT f\n", cx).await;
    // The grammar is the one the editor highlights with.
    cx.update(|_, _| {
        assert!(
            gpui_component::highlighter::LanguageRegistry::singleton()
                .language("sql")
                .is_some_and(|language| language.name == "sql" && !language.highlights.is_empty())
        );
    })
    .unwrap();
}

#[cfg(debug_assertions)]
async fn browse_rows(document: &Entity<SqlConsole>, run_all: &str, cx: &mut AsyncWindowContext) {
    let script = format!("{}\nSELECT 3;", super::preview::MANY_ORDERS);
    cx.update(|window, cx| {
        let editor = document.read(cx).editor.clone();
        editor.update(cx, |input, cx| {
            input.set_value(script.clone(), window, cx);
            input.focus(window, cx);
        });
    }).unwrap();
    press(run_all, cx).await;
    until(|cx| document.read(cx).phase == Phase::Ready, cx).await;
    next_frame(cx).await;
    for key in ["f6", "space", "down", "down", "up"] {
        press(key, cx).await;
    }
    cx.update(|window, cx| {
        let view = document.read(cx);
        assert!(view.grid_focus.is_focused(window));
        let grid = view.grid().unwrap();
        assert_eq!(grid.selected_row, Some(1));
        assert!(grid.details);
        assert!(grid.rows_scroll.is_scrollable());
    }).unwrap();
    for key in ["right", "end"] {
        press(key, cx).await;
    }
    let position = |grid: &Grid| (grid.columns_scroll.offset().x, grid.rows_scroll.0.borrow().base_handle.offset().y);
    let saved = document.read_with(cx, |view, _| {
        let grid = view.grid().unwrap();
        assert_eq!((grid.offset, grid.selected_row), (9800, Some(199)));
        assert_eq!(grid.rows[199][0].as_deref(), Some("10000"));
        assert!(grid.details);
        let (x, y) = position(grid);
        assert!(y < gpui::px(0.));
        if grid.columns_scroll.max_offset().width > gpui::px(0.) {
            assert!(x < gpui::px(0.));
        }
        (x, y)
    }).unwrap();
    for index in [1, 0] {
        document.update(cx, |view, cx| {
            view.selected = index;
            cx.notify();
        }).unwrap();
        next_frame(cx).await;
        document.read_with(cx, |view, _| {
            let grid = view.grid().unwrap();
            assert_eq!(position(grid), if index == 0 { saved } else { Default::default() });
            assert_eq!(grid.details, index == 0);
        }).unwrap();
    }
    press("pageup", cx).await;
    document.read_with(cx, |view, _| {
        assert!(view.grid().unwrap().selected_row.unwrap() < 198);
    }).unwrap();
    press("pagedown", cx).await;
    cx.update(|window, cx| {
        document.update(cx, |view, cx| {
            assert_eq!(view.grid().unwrap().selected_row, Some(199));
            view.go_to_row(199, window, cx);
        });
    }).unwrap();
    next_frame(cx).await;
    press("down", cx).await;
    document.read_with(cx, |view, _| {
        let grid = view.grid().unwrap();
        assert_eq!((grid.offset, grid.selected_row), (200, Some(0)));
        assert_eq!(grid.rows[0][0].as_deref(), Some("201"));
        assert!(grid.details);
    }).unwrap();
    press("up", cx).await;
    document.read_with(cx, |view, _| {
        let grid = view.grid().unwrap();
        assert_eq!((grid.offset, grid.selected_row), (0, Some(199)));
        assert!(grid.details);
    }).unwrap();
    for key in ["home", "escape"] {
        press(key, cx).await;
    }
    document.read_with(cx, |view, _| {
        let grid = view.grid().unwrap();
        assert_eq!(grid.selected_row, Some(0));
        assert!(!grid.details);
        assert_eq!(grid.rows_scroll.0.borrow().base_handle.offset().y, gpui::px(0.));
    }).unwrap();
    press("space", cx).await;
    cx.update(|window, cx| {
        let view = document.read(cx);
        assert!(view.grid().unwrap().details);
        view.field_filter.read(cx).focus_handle(cx).focus(window);
    }).unwrap();
    next_frame(cx).await;
    press("space", cx).await;
    cx.update(|window, cx| {
        let view = document.read(cx);
        assert_eq!(view.field_filter.read(cx).value(), " ");
        assert!(view.grid().unwrap().details);
        view.grid_focus.focus(window);
    }).unwrap();
    next_frame(cx).await;
    press("space", cx).await;
    press("f6", cx).await;
    cx.update(|window, cx| {
        let view = document.read(cx);
        assert!(!view.grid().unwrap().details);
        assert!(view.editor.read(cx).focus_handle(cx).is_focused(window));
        assert_eq!(view.editor.read(cx).value(), script);
    }).unwrap();
    println!("Verified keyboard navigation across 10,000 result rows, details, and independent filter and editor focus.");
}

pub(in super::super) fn smoke(workspace: WeakEntity<Workspace>, window: &mut Window, cx: &mut App) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let (core, directory) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    let fixture = Arc::new(Fixture::default());
    let document = cx.new(|cx| {
        let mut view = SqlConsole::disconnected(
            core,
            runtime.handle().clone(),
            "web-1".into(),
            "smoke-console".into(),
            window,
            cx,
        );
        view.fixture = Some(fixture.clone());
        view.phase = Phase::Ready;
        view
    });
    let id = workspace
        .update(cx, |view, cx| {
            assert!(matches!(view.source, Source::Smoke));
            let id = view.next_id;
            view.next_id += 1;
            view.attach_console(id, "Orders".into(), document.clone(), window, cx);
            id
        })
        .unwrap();
    let editor = document.read(cx).editor.clone();
    editor.update(cx, |input, cx| {
        input.set_value(SCRIPT, window, cx);
        input.set_cursor_position(
            input
                .text()
                .offset_to_position(SCRIPT.find("SELECT 20").unwrap()),
            window,
            cx,
        );
    });
    window
        .spawn(cx, async move |cx| {
            exercise(workspace, id, &document, &editor, &fixture, cx).await;
            drop((document, runtime, directory));
        })
        .detach();
}

async fn exercise(
    workspace: WeakEntity<Workspace>,
    id: usize,
    document: &Entity<SqlConsole>,
    editor: &Entity<InputState>,
    fixture: &Fixture,
    cx: &mut AsyncWindowContext,
) {
    let (run, all) = if cfg!(target_os = "macos") {
        ("cmd-enter", "cmd-shift-enter")
    } else {
        ("ctrl-enter", "ctrl-shift-enter")
    };
    next_frame(cx).await;
    next_frame(cx).await;
    for _ in 0.."SELECT 2".len() {
        press("shift-right", cx).await;
    }
    cx.update(|window, cx| {
        editor.update(cx, |input, cx| {
            assert!(input.focus_handle(cx).is_focused(window));
            let selection = input.selected_text_range(true, window, cx).unwrap().range;
            let selected = input.text_for_range(selection, &mut None, window, cx);
            assert_eq!(selected.as_deref(), Some("SELECT 2"));
        });
    })
    .unwrap();
    expect_run(run, document, &[("SELECT 2", "2")], cx).await;

    // Run all ignores the selection still present in the input.
    expect_run(
        all,
        document,
        &[
            ("SELECT '🐟';", "🐟"),
            ("SELECT 20;", "20"),
            ("SELECT 3;", "3"),
        ],
        cx,
    )
    .await;
    cx.update(|window, cx| {
        editor.update(cx, |input, cx| {
            let cursor = input.text().offset_to_position(SCRIPT.find("20").unwrap());
            input.set_cursor_position(cursor, window, cx);
        });
    })
    .unwrap();
    expect_run(run, document, &[("SELECT 20;", "20")], cx).await;
    #[cfg(debug_assertions)]
    browse_rows(document, all, cx).await;

    cx.update(|window, cx| {
        editor.update(cx, |input, cx| {
            input.set_value(format!("{SLOW}\nSELECT 3;"), window, cx);
            input.focus(window, cx);
        });
    })
    .unwrap();
    press(all, cx).await;
    until(|_| fixture.sleeping.load(Ordering::Acquire), cx).await;
    press("escape", cx).await;
    until(|cx| document.read(cx).phase == Phase::Ready, cx).await;
    cx.update(|window, cx| {
        let view = document.read(cx);
        assert_eq!(view.results.len(), 2);
        assert!(view.results[0].message.as_deref().unwrap().starts_with("Canceled"));
        assert!(view.results[1].message.is_none(), "statement after cancellation was run");
        assert!(editor.read(cx).focus_handle(cx).is_focused(window));
    })
    .unwrap();
    complete(document, editor, cx).await;
    let table = cx.update(|window, cx| {
        workspace.update(cx, |workspace, cx| {
            let table = workspace.open_console_table(id, "public", SLOW_TABLE, window, cx).unwrap();
            assert_ne!(table, id);
            assert_eq!(workspace.layout.active, table);
            table
        }).unwrap()
    }).unwrap();
    until(|_| fixture.sleeping.load(Ordering::Acquire), cx).await;
    cx.update(|window, cx| {
        workspace.update(cx, |workspace, cx| workspace.select(id, window, cx)).unwrap();
    }).unwrap();
    next_frame(cx).await;
    cx.update(|window, cx| {
        window.dispatch_keystroke(gpui::Keystroke::parse("escape").unwrap(), cx);
        assert!(fixture.sleeping.load(Ordering::Acquire));
        assert_eq!(document.read(cx).results.len(), 2);
        workspace.update(cx, |workspace, cx| workspace.select(table, window, cx)).unwrap();
    }).unwrap();
    next_frame(cx).await;
    press("escape", cx).await;
    until(|cx| document.read(cx).phase == Phase::Ready, cx).await;
    document.read_with(cx, |view, _| {
        assert!(matches!(view.results[0].outcome, Some(execution::Outcome::Canceled)));
    }).unwrap();
    let next_table = cx.update(|window, cx| {
        workspace.update(cx, |workspace, cx| {
            assert_eq!(workspace.layout.active, table);
            assert_eq!(workspace.open_console_table(id, "public", SLOW_TABLE, window, cx), Some(table));
            workspace.close(table, window, cx);
            assert!(workspace.tab(table).is_none());
            assert_eq!(workspace.layout.active, id);
            workspace.open_console_table(id, "public", SLOW_TABLE, window, cx).unwrap()
        }).unwrap()
    }).unwrap();
    assert_ne!(next_table, table);
    until(|_| fixture.sleeping.load(Ordering::Acquire), cx).await;
    fixture.fail_cancel.store(true, Ordering::Release);
    cx.update(|window, cx| {
        workspace.update(cx, |workspace, cx| workspace.close(next_table, window, cx)).unwrap();
    }).unwrap();
    until(|cx| document.read(cx).phase == Phase::Ready, cx).await;
    cx.update(|window, cx| {
        assert!(document.read(cx).status.is_empty());
        workspace.update(cx, |workspace, cx| {
            assert!(workspace.tab(next_table).is_none());
            assert_eq!(workspace.layout.active, id);
            assert!(matches!(workspace.tab(id).map(|t| &t.content), Some(Content::Console(v)) if v.entity_id() == document.entity_id()));
            workspace.close(id, window, cx);
        }).unwrap();
        println!("Verified SQL keyboard selection, current statement, Run all results and Escape cancellation in the active document.");
        println!("Verified table tabs keep SQL results separate, reuse an open table, and scope Escape to the tab loading rows.");
        println!("Verified schema-aware completion, its Enter and Escape keys and the PostgreSQL grammar in the SQL editor.");
        crate::connections::smoke(window, cx, crate::workspace::records_editor::smoke);
    }).unwrap();
}
