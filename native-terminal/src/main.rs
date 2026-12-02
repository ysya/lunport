mod benchmark;
mod paint;

use benchmark::Benchmark;
use gpui::{
    App, Application, Bounds, ClipboardItem, Context, FocusHandle, KeyBinding, MouseButton,
    MouseDownEvent, MouseMoveEvent, TitlebarOptions, Window, WindowBounds, WindowOptions, actions,
    canvas, div, prelude::*, px, rgb, size,
};
use lunport_terminal_replay::{DEMO, MAX_CAPTURE_BYTES, Replay};
use paint::{BACKGROUND, Grid};
use std::{cell::Cell, env, fs::File, io::Read, path::PathBuf, rc::Rc};

actions!(terminal_replay, [Restart, Close, CopySelection]);

struct Workspace {
    replay: Replay,
    focus: FocusHandle,
    playing: bool,
    smoke: bool,
    benchmark: Option<Benchmark>,
    selected_pane: Option<usize>,
}

impl Workspace {
    fn restart(&mut self, cx: &mut Context<Self>) {
        if self.benchmark.is_some() {
            return;
        }
        self.replay.restart();
        self.playing = true;
        cx.notify();
    }
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.playing {
            self.playing = self.replay.advance();
        }
        let painted = (self.smoke && !self.playing).then(|| Rc::new(Cell::new(0)));
        if self.playing {
            cx.on_next_frame(window, |_, _, cx| cx.notify());
        } else if let Some(painted) = painted.clone() {
            let count = self.replay.panes.len();
            window.on_next_frame(move |_, cx| {
                assert_eq!(painted.get(), count, "incomplete final frame");
                println!("Rendered {count} terminal panes");
                cx.quit();
            });
        }

        let mut root = div()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(0x222832))
            .gap_px()
            .track_focus(&self.focus)
            .on_action(cx.listener(|view, _: &Restart, _, cx| view.restart(cx)))
            .on_action(cx.listener(|view, _: &CopySelection, _, cx| {
                if let Some(text) = view
                    .selected_pane
                    .and_then(|i| view.replay.panes[i].terminal.selected_text())
                {
                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                }
            }))
            .on_action(|_: &Close, window, _| window.remove_window());
        let columns = if self.replay.panes.len() == 1 { 1 } else { 2 };
        for (row_index, panes) in self.replay.panes.chunks(columns).enumerate() {
            let mut row = div().flex().flex_1().min_h_0().gap_px();
            for (column, pane) in panes.iter().enumerate() {
                let index = row_index * columns + column;
                let selection = if self.selected_pane == Some(index) {
                    pane.terminal.selection()
                } else {
                    None
                };
                let grid = Grid::from_screen(
                    pane.screen(),
                    selection,
                    paint::TerminalStyle::new(14., true),
                );
                let header = div()
                    .text_xs()
                    .text_color(rgb(0xb4bfcd))
                    .px_2()
                    .py_1()
                    .child(pane.name().to_owned());
                let painted = painted.clone();
                let frame = self
                    .benchmark
                    .as_ref()
                    .and_then(Benchmark::frame)
                    .map(|frame| (frame, cx.weak_entity()));
                let geometry = Rc::new(Cell::new(None));
                let painted_geometry = geometry.clone();
                let click_geometry = geometry.clone();
                let drag_geometry = geometry.clone();
                let surface = canvas(
                    |_, _, _| (),
                    move |bounds, _, window, cx| {
                        painted_geometry.set(grid.paint(bounds, window, cx));
                        if let Some((frame, view)) = frame {
                            frame.painted(index, view, window);
                        }
                        if let Some(painted) = painted {
                            painted.set(painted.get() + 1);
                        }
                    },
                )
                .size_full();
                row = row.child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .bg(rgb(BACKGROUND))
                        .child(header)
                        .child(
                            div()
                                .flex_1()
                                .min_h_0()
                                .px_2()
                                .overflow_hidden()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |view, event: &MouseDownEvent, window, cx| {
                                        if let Some(grid) = click_geometry.get() {
                                            view.selected_pane = Some(index);
                                            view.replay.panes[index].terminal.begin_selection(
                                                grid.cell_boundary(event.position),
                                            );
                                            view.focus.focus(window);
                                            cx.notify();
                                        }
                                    }),
                                )
                                .on_mouse_move(cx.listener(
                                    move |view, event: &MouseMoveEvent, _, cx| {
                                        if event.dragging()
                                            && view.selected_pane == Some(index)
                                            && let Some(grid) = drag_geometry.get()
                                            && view.replay.panes[index].terminal.extend_selection(
                                                grid.cell_boundary(event.position),
                                            )
                                        {
                                            cx.notify();
                                        }
                                    },
                                ))
                                .on_scroll_wheel(cx.listener(
                                    move |view, event: &gpui::ScrollWheelEvent, _, cx| {
                                        if let Some(grid) = geometry.get()
                                            && view.benchmark.is_none()
                                        {
                                            let height = grid.row_height;
                                            let lines =
                                                f32::from(event.delta.pixel_delta(height).y)
                                                    / f32::from(height);
                                            if view.replay.panes[index].terminal.scroll_lines(lines)
                                            {
                                                cx.notify();
                                            }
                                        }
                                    },
                                ))
                                .child(surface),
                        ),
                );
            }
            root = root.child(row);
        }
        root
    }
}

fn recording(path: Option<PathBuf>) -> Result<String, String> {
    let Some(path) = path else {
        return Ok(DEMO.to_owned());
    };
    let file = File::open(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut text = String::new();
    file.take((MAX_CAPTURE_BYTES + 1) as u64)
        .read_to_string(&mut text)
        .map_err(|error| error.to_string())?;
    Ok(text)
}

fn run() -> Result<(), String> {
    let mut four = false;
    let mut smoke = false;
    let mut interval = None;
    let mut path = None;
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--four-panes" {
            four = true;
        } else if arg == "--smoke" {
            smoke = true;
        } else if arg == "--benchmark" {
            let ms = args
                .next()
                .and_then(|value| value.to_str()?.parse::<std::num::NonZeroU16>().ok())
                .ok_or("--benchmark needs a positive interval in milliseconds")?;
            interval = Some(std::time::Duration::from_millis(u64::from(ms.get())));
        } else if arg == "--help" || arg == "-h" {
            println!(
                "Usage: lunport-terminal-replay [--four-panes] [--smoke | --benchmark <interval-ms>] [recording.json]\nSpace replays the recording. The benchmark runner collects measurements and closes the window."
            );
            return Ok(());
        } else if arg.to_string_lossy().starts_with('-') || path.is_some() {
            return Err("Expected at most one recording path. Use --help for usage.".into());
        } else {
            path = Some(PathBuf::from(arg));
        }
    }
    if smoke && interval.is_some() {
        return Err("Choose either --smoke or --benchmark".into());
    }
    let replay = Replay::load(&recording(path)?, four)?;
    Application::new().run(move |cx: &mut App| {
        cx.bind_keys([
            KeyBinding::new("space", Restart, None),
            KeyBinding::new(
                if cfg!(target_os = "macos") {
                    "cmd-c"
                } else {
                    "ctrl-shift-c"
                },
                CopySelection,
                None,
            ),
            KeyBinding::new("secondary-w", Close, None),
        ]);
        lunport_terminal_replay::quit_after_last_window(cx);
        let bounds = Bounds::centered(None, size(px(1280.), px(800.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Lunport Terminal Replay".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            move |window, cx| {
                cx.new(|cx| {
                    let focus = cx.focus_handle();
                    focus.focus(window);
                    Workspace {
                        replay,
                        focus,
                        playing: interval.is_none(),
                        selected_pane: None,
                        smoke,
                        benchmark: interval.map(|interval| Benchmark::start(interval, cx)),
                    }
                })
            },
        )
        .expect("open the terminal window");
        cx.activate(true);
    });
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}
