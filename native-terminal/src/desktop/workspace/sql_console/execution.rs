use super::*;
use gpui::{App, EntityInputHandler, Focusable, Global, KeyBinding, KeyDownEvent, Pixels, actions, px};
use gpui_component::{
    ActiveTheme, RopeExt,
    input::{self, Input},
};
use lunport_service::desktop_core::sql::Truncation;

actions!(native_sql, [RunCurrent, RunAll, CancelQuery]);

/// The editor's text size and line height in rems: the web console's 12.5 and 20 pixels.
const EDITOR_TEXT: f32 = 0.833333;
const EDITOR_LINE: f32 = 1.333333;

pub(super) fn line_number_digits(lines: usize) -> usize {
    lines.max(1).ilog10() as usize + 1
}

fn reserved_gutter_digits(lines: usize) -> usize {
    // gpui-component reserves one extra digit, within its five-to-eight digit range.
    (line_number_digits(lines) + 1).clamp(5, 8)
}

fn gutter_pull(lines: usize, digit: Pixels, rem: Pixels) -> Pixels {
    let reserved_width = digit * reserved_gutter_digits(lines) as f32 + px(16.);
    // CodeMirror's line-number box is at least 20 px, or the number plus 8 px of padding. Its other gutter and code padding
    // use another 15 px at the default text size.
    let shown_width = (digit * line_number_digits(lines) as f32 + px(8.)).max(px(20.)) + rem;
    (reserved_width - shown_width).max(px(0.))
}

struct SqlKeys;
impl Global for SqlKeys {}

#[cfg(target_os = "macos")]
const KEYS: (&str, &str) = ("cmd-enter", "cmd-shift-enter");
#[cfg(not(target_os = "macos"))]
const KEYS: (&str, &str) = ("ctrl-enter", "ctrl-shift-enter");

pub(super) fn bind_keys(cx: &mut App) {
    if cx.has_global::<SqlKeys>() {
        return;
    }
    cx.set_global(SqlKeys);
    cx.bind_keys(bindings());
}

fn bindings() -> [KeyBinding; 3] {
    [
        KeyBinding::new(KEYS.0, RunCurrent, Some("SqlEditor > Input")),
        KeyBinding::new(KEYS.1, RunAll, Some("SqlEditor > Input")),
        KeyBinding::new(
            "escape",
            CancelQuery,
            Some("RunningSqlConsole > SqlEditor > Input"),
        ),
    ]
}

pub(super) struct ResultTab {
    pub(super) sql: Arc<str>,
    start: Option<usize>,
    pub(super) message: Option<String>,
    /// What the statement came to, as its tab and its body say it; none until it is answered.
    pub(super) outcome: Option<Outcome>,
    error_at: Option<u32>,
    pub(super) grid: Option<Grid>,
}

/// What one statement of a run came to.
pub(super) enum Outcome {
    Rows {
        truncated: Option<Truncation>,
        elapsed_ms: u32,
    },
    Done {
        command_tag: String,
        elapsed_ms: u32,
    },
    /// The server's refusal with its SQLSTATE before it, or why the statement could not be sent.
    Failed(String),
    Canceled,
}

impl ResultTab {
    /// The tab of a statement not yet answered; `start` is where it begins in the editor, if it came from there.
    pub(super) fn pending(sql: Arc<str>, start: Option<usize>) -> Self {
        Self {
            sql,
            start,
            message: None,
            outcome: None,
            error_at: None,
            grid: None,
        }
    }

    /// Takes the statement's answer; whether it stops the run.
    pub(super) fn answer(&mut self, answer: Result<ConsoleRun, String>) -> bool {
        let stopped = !matches!(
            &answer,
            Ok(ConsoleRun::Rows { .. } | ConsoleRun::Done { .. })
        );
        self.outcome = Some(match &answer {
            Ok(ConsoleRun::Rows {
                truncated,
                elapsed_ms,
                ..
            }) => Outcome::Rows {
                truncated: *truncated,
                elapsed_ms: *elapsed_ms,
            },
            Ok(ConsoleRun::Done {
                command_tag,
                elapsed_ms,
            }) => Outcome::Done {
                command_tag: command_tag.clone(),
                elapsed_ms: *elapsed_ms,
            },
            Ok(ConsoleRun::Failed {
                message, sqlstate, ..
            }) => Outcome::Failed(match sqlstate {
                Some(code) => format!("{code} {message}"),
                None => message.clone(),
            }),
            Ok(ConsoleRun::Canceled { .. }) => Outcome::Canceled,
            Err(message) => Outcome::Failed(message.clone()),
        });
        self.message = Some(match answer {
            Ok(ConsoleRun::Rows {
                columns,
                first_page,
                result_id,
                row_count,
                truncated,
                elapsed_ms,
            }) => {
                self.grid = Some(Grid {
                    columns,
                    page_size: first_page.len() as u32,
                    first_column: 0,
                    selected_row: None,
                    details: false,
                    expanded: None,
                    rows: first_page,
                    result_id,
                    count: row_count,
                    offset: 0,
                });
                let limit = match truncated {
                    Some(Truncation::Rows) => " · Row limit reached",
                    Some(Truncation::Bytes) => " · Result size limit reached",
                    Some(Truncation::Kept) => " · Console result storage limit reached",
                    None => "",
                };
                format!("{row_count} rows · {elapsed_ms} ms{limit}")
            }
            Ok(ConsoleRun::Done {
                command_tag,
                elapsed_ms,
            }) => format!("{command_tag} · {elapsed_ms} ms"),
            Ok(ConsoleRun::Failed {
                message,
                sqlstate,
                position,
                ..
            }) => {
                self.error_at = position;
                match sqlstate {
                    Some(code) => format!("{code} · {message}"),
                    None => message,
                }
            }
            Ok(ConsoleRun::Canceled { elapsed_ms }) => format!("Canceled · {elapsed_ms} ms"),
            Err(message) => message,
        });
        stopped
    }
}

impl SqlConsole {
    pub(super) fn grid(&self) -> Option<&Grid> {
        self.results.get(self.selected)?.grid.as_ref()
    }

    pub(super) fn grid_mut(&mut self) -> Option<&mut Grid> {
        self.results.get_mut(self.selected)?.grid.as_mut()
    }

    pub(super) fn console_element(&self, cx: &mut Context<Self>) -> gpui::Div {
        div()
            .key_context(if self.running_here() && self.table_id.is_none() {
                "RunningSqlConsole"
            } else {
                "SqlConsole"
            })
            .on_action(cx.listener(|this, _: &CancelQuery, window, cx| {
                if !this.running_here()
                    || this.editor.update(cx, |e, cx| e.marked_text_range(window, cx).is_some())
                {
                    cx.propagate();
                } else if !this.completion_key(&input::Escape, window, cx) {
                    // An open completion list closes first; the next Escape cancels.
                    this.cancel(cx);
                }
            }))
    }

    pub(super) fn running_here(&self) -> bool {
        self.phase == Phase::Running && self.run_table == self.table_id
    }

    /// The table pane can cancel a load it owns. Menus consume Escape before this bubbling key handler.
    pub(super) fn table_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if event.keystroke.key == "escape"
            && !event.is_held
            && !window.default_prevented()
            && self.running_here()
        {
            window.prevent_default();
            cx.stop_propagation();
            self.cancel(cx);
        }
    }

    /// The editor in the key context its run keys are bound in, laid out as the web console's: 12.5-pixel monospace text on lines
    /// of 20, 4 pixels above the first, on the card colour. The caller gives it its place in the console.
    pub(super) fn editor_element(&self, window: &mut Window, cx: &mut Context<Self>) -> gpui::Div {
        let ground = cx.theme().group_box;
        let mono = crate::ui::mono(cx);
        let rem = window.rem_size();
        // Pull only the unused part of the gutter out of sight.
        let line_count = self.editor.read(cx).text().lines_len();
        let size = rems(EDITOR_TEXT).to_pixels(rem);
        let digit = window
            .text_system()
            .shape_line(
                "+".into(),
                size,
                &[gpui::TextRun {
                    len: 1,
                    font: gpui::font(mono.clone()),
                    color: gpui::black(),
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                }],
                None,
            )
            .width;
        let pull = gutter_pull(line_count, digit, rem);
        div()
            .key_context("SqlEditor")
            .capture_action(cx.listener(|this, action: &input::Enter, window, cx| {
                if !action.secondary {
                    this.completion_key(action, window, cx);
                }
            }))
            .capture_action(cx.listener(|this, action: &input::Escape, window, cx| {
                this.completion_key(action, window, cx);
            }))
            .on_action(cx.listener(|this, _: &RunCurrent, window, cx| this.run(false, window, cx)))
            .on_action(cx.listener(|this, _: &RunAll, window, cx| this.run(true, window, cx)))
            .flex()
            .overflow_hidden()
            .bg(ground)
            .child(
                Input::new(&self.editor)
                    .w_auto()
                    .flex_1()
                    .h_full()
                    .ml(-pull)
                    .pl(px(0.))
                    .pr(px(2.))
                    .pt(px(4.))
                    .pb(px(4.))
                    .bordered(false)
                    .rounded(px(0.))
                    .bg(ground)
                    .font_family(mono)
                    .text_size(rems(EDITOR_TEXT))
                    .line_height(rems(EDITOR_LINE)),
            )
    }

    /// Give `action` to the editor's completion list; whether one was open and took it. The key then ends there, so
    /// that it neither reaches the text nor anything around the editor.
    fn completion_key(
        &mut self,
        action: &dyn gpui::Action,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let taken = self.editor.update(cx, |editor, cx| {
            editor.handle_action_for_context_menu(action.boxed_clone(), window, cx)
        });
        if taken {
            cx.stop_propagation();
        }
        taken
    }

    pub(super) fn run(&mut self, all: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.phase != Phase::Ready {
            return;
        }
        self.completion_key(&input::Escape, window, cx);
        let Some((text, range)) = self.editor.update(cx, |e, cx| {
            if e.marked_text_range(window, cx).is_some() {
                return None;
            }
            let range = e.selected_text_range(true, window, cx)?.range;
            let from = e.text().offset_utf16_to_offset(range.start);
            let to = e.text().offset_utf16_to_offset(range.end);
            Some((e.value(), from..to))
        }) else {
            return;
        };
        match statements::to_run(&text, range, all) {
            Ok(ranges) => self.start_batch(
                ranges
                    .into_iter()
                    .map(|r| (Some(r.start), Arc::from(&text[r])))
                    .collect(),
                window,
                cx,
            ),
            Err(message) => {
                self.status = message.into();
                cx.notify();
            }
        }
    }

    pub(super) fn start_batch(
        &mut self,
        statements: Vec<(Option<usize>, Arc<str>)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.phase != Phase::Ready || statements.is_empty() {
            return;
        }
        self.phase = Phase::Running;
        self.selected = 0;
        self.reset_grid_scroll();
        // A run says how it goes in its result tabs and the spinner; the notice of the last Run goes, as the web console's does.
        self.status.clear();
        self.results = statements
            .iter()
            .map(|(start, sql)| ResultTab::pending(sql.clone(), *start))
            .collect();
        let (request, requests) = watch::channel(0);
        self.cancel_request = Some(request);
        let (send, events) = async_channel::bounded(1);
        let core = self.core.clone();
        let id = self.id.clone();
        // A table's rows are kept apart from the SQL editor's, so reading a table again discards only that table's results.
        let run_table = self.table_id;
        self.run_table = run_table;
        let document = self.document_key(run_table);
        let generation = self.generation;
        let fixture = self.fixture.clone();
        let job = self.runtime.spawn(async move {
            let statements = statements.into_iter().map(|(_, sql)| sql).collect();
            if let Some(fixture) = fixture {
                return fixture.execute(statements, requests, send).await;
            }
            batch::execute(
                statements,
                |sql, fresh| {
                    let (service, id, document) = (core.sql(), id.as_str(), document.as_str());
                    async move {
                        service
                            .run_for_document(id, &sql, fresh, Some(document))
                            .await
                    }
                },
                || core.sql().cancel(&id),
                requests,
                send,
            )
            .await;
        });
        cx.spawn_in(window, async move |view, cx| {
            while let Ok(event) = events.recv().await {
                let current = view.update_in(cx, |this, window, cx| {
                    if this.generation != generation || this.phase != Phase::Running {
                        return false;
                    }
                    match event {
                        batch::Event::CancelError(error) => this.status = error,
                        batch::Event::Answer(index, answer) => {
                            if run_table.is_some_and(|id| !this.tables.contains_key(&id)) {
                                return true;
                            }
                            let shown = this.table_id == run_table;
                            let (tabs, selected) = if shown {
                                (&mut this.results, &mut this.selected)
                            } else if let Some((tabs, selected)) = this.stash.get_mut(&run_table) {
                                (tabs, selected)
                            } else {
                                return true;
                            };
                            let Some(tab) = tabs.get_mut(index) else { return true };
                            let stopped = tab.answer(answer);
                            if stopped {
                                *selected = index;
                                if shown && this.editor.read(cx).focus_handle(cx).is_focused(window) {
                                    this.place_error(index, window, cx);
                                }
                            }
                        }
                    }
                    cx.notify();
                    true
                });
                if !matches!(current, Ok(true)) {
                    return;
                }
            }
            let outcome = job.await;
            let _ = view.update(cx, |this, cx| {
                if this.generation != generation || this.phase != Phase::Running {
                    return;
                }
                this.phase = Phase::Ready;
                this.cancel_request = None;
                if let Some(id) = run_table.filter(|id| !this.tables.contains_key(id)) {
                    this.release_table_results(id);
                }
                if let Err(e) = outcome {
                    this.status = e.to_string();
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn place_error(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let result = &self.results[index];
        let (Some(start), Some(position)) = (result.start, result.error_at) else {
            return;
        };
        self.editor.update(cx, |editor, cx| {
            let text = editor.value();
            if text.get(start..start + result.sql.len()) != Some(&*result.sql) {
                return;
            }
            let offset = result
                .sql
                .char_indices()
                .nth(position.saturating_sub(1) as usize)
                .map_or(result.sql.len(), |(i, _)| i);
            editor.set_cursor_position(
                editor.text().offset_to_position(start + offset),
                window,
                cx,
            );
        });
    }

    pub(super) fn cancel(&mut self, cx: &mut Context<Self>) {
        if let Some(request) = &self.cancel_request {
            request.send_modify(|count| *count = count.saturating_add(1));
            cx.notify();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{KeyContext, Keymap, Keystroke};

    #[test]
    fn line_number_gutter_keeps_all_digits_as_the_document_grows() {
        let digit = px(7.5);
        let gutter = |lines| digit * reserved_gutter_digits(lines) as f32 + px(16.)
            - gutter_pull(lines, digit, px(15.));
        assert_eq!(gutter(1), px(35.));
        assert_eq!(gutter(10), px(38.));
        assert_eq!(gutter(1_000), px(53.));
        assert_eq!(gutter(10_000), px(60.5));
        assert_eq!(gutter(100_000), px(68.));
    }

    #[test]
    fn keyboard_actions_require_this_editor_and_cancel_requires_a_run() {
        let keys = Keymap::new(Vec::from(bindings()));
        let action = |key: &str, contexts: &[&str]| {
            let stack: Vec<_> = contexts
                .iter()
                .map(|s| KeyContext::parse(s).unwrap())
                .collect();
            let (matches, _) = keys.bindings_for_input(&[Keystroke::parse(key).unwrap()], &stack);
            matches.first().map(|b| b.action().name().to_owned())
        };
        let editor = ["Workspace", "SqlConsole", "SqlEditor", "Input"];
        let running = ["Workspace", "RunningSqlConsole", "SqlEditor", "Input"];
        assert_eq!(
            action(KEYS.0, &editor),
            Some(gpui::Action::name(&RunCurrent).to_owned())
        );
        assert_eq!(
            action(KEYS.1, &editor),
            Some(gpui::Action::name(&RunAll).to_owned())
        );
        assert_eq!(
            action("escape", &running),
            Some(gpui::Action::name(&CancelQuery).to_owned())
        );
        assert!(action("escape", &["Workspace", "RunningSqlConsole", "Button"]).is_none());
        assert!(action("escape", &editor).is_none());
        assert!(action("enter", &editor).is_none());
        assert!(action(KEYS.0, &["Workspace", "Input"]).is_none());
        assert!(action(KEYS.1, &["Workspace", "SqlEditor"]).is_none());
    }
}
