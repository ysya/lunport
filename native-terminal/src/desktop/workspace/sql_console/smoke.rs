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

#[derive(Default)]
pub(super) struct Fixture {
    result_id: AtomicU32,
    sleeping: AtomicBool,
    cancel: Notify,
}

impl Fixture {
    pub(super) async fn execute(
        &self,
        statements: Vec<Arc<str>>,
        requests: watch::Receiver<u64>,
        events: async_channel::Sender<batch::Event>,
    ) {
        batch::execute(
            statements,
            |sql, _| async move {
                let value = match sql.as_ref() {
                    "SELECT '🐟';" => "🐟",
                    "SELECT 20;" => "20",
                    "SELECT 3;" => "3",
                    "SELECT 2" => "2",
                    SLOW => {
                        self.sleeping.store(true, Ordering::Release);
                        self.cancel.notified().await;
                        return Ok(ConsoleRun::Canceled { elapsed_ms: 1 });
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
            },
            || async {
                self.cancel.notify_one();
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
            view.attach_console(id, "Orders · SQL".into(), document.clone(), window, cx);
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
        workspace.update(cx, |workspace, cx| {
            assert_eq!(workspace.layout.active, id);
            assert!(matches!(workspace.tab(id).map(|t| &t.content), Some(Content::Console(v)) if v.entity_id() == document.entity_id()));
            workspace.close(id, window, cx);
        }).unwrap();
        println!("Verified SQL keyboard selection, current statement, Run all results and Escape cancellation in the active document.");
        crate::connections::smoke(window, cx, crate::workspace::records_editor::smoke);
    }).unwrap();
}
