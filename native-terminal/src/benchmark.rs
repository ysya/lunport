use crate::Workspace;
use gpui::{Context, WeakEntity, Window};
use serde::Serialize;
use std::{
    cell::Cell,
    rc::Rc,
    time::{Duration, Instant},
};

pub(super) struct Benchmark {
    epoch: Instant,
    interval: Duration,
    display: Option<(u32, f32)>,
    frame: Option<Frame>,
    samples: Vec<Sample>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Sample {
    arrival_ms: f64,
    renderer_ms: f64,
    next_frame_ms: f64,
}

#[derive(Clone)]
pub(super) struct Frame {
    started: Instant,
    painted: Rc<Cell<u8>>,
    panes: usize,
}

impl Benchmark {
    pub(super) fn start(interval: Duration, cx: &Context<Workspace>) -> Self {
        let bench = Self {
            epoch: Instant::now() + Duration::from_millis(500),
            interval,
            display: None,
            frame: None,
            samples: Vec::new(),
        };
        bench.schedule(cx);
        bench
    }

    pub(super) fn frame(&self) -> Option<Frame> {
        self.frame.clone()
    }

    fn schedule(&self, cx: &Context<Workspace>) {
        let deadline = self.epoch + self.interval * (self.samples.len() as u32 + 1);
        let timer = cx
            .background_executor()
            .timer(deadline.saturating_duration_since(Instant::now()));
        cx.spawn(async move |view, cx| {
            timer.await;
            let _ = view.update(cx, |view, cx| {
                let bench = view.benchmark.as_mut().expect("benchmark mode");
                let started = Instant::now();
                if view.replay.advance() {
                    bench.frame = Some(Frame {
                        started,
                        painted: Rc::default(),
                        panes: view.replay.panes.len(),
                    });
                    cx.notify();
                } else {
                    let rows: Vec<_> = view
                        .replay
                        .panes
                        .iter()
                        .map(|pane| {
                            let screen = pane.screen();
                            let (rows, cols) = screen.size();
                            screen
                                .rows(0, cols.get())
                                .nth(usize::from(rows.get() - 1))
                                .unwrap()
                        })
                        .collect();
                    println!(
                        "{}",
                        serde_json::json!({
                            "samples": bench.samples, "rows": rows, "display": bench.display,
                            "pids": {"host": std::process::id()},
                        })
                    );
                }
            });
        })
        .detach();
    }
}

impl Frame {
    pub(super) fn painted(&self, index: usize, view: WeakEntity<Workspace>, window: &Window) {
        let before = self.painted.get();
        let after = before | (1 << index);
        self.painted.set(after);
        if before == after || after.count_ones() as usize != self.panes {
            return;
        }
        let started = self.started;
        let renderer_ms = started.elapsed().as_secs_f64() * 1000.;
        window.on_next_frame(move |window, cx| {
            let next_frame_ms = started.elapsed().as_secs_f64() * 1000.;
            let display = (
                u32::from(window.display(cx).expect("visible benchmark window").id()),
                window.scale_factor(),
            );
            let _ = view.update(cx, |view, cx| {
                let bench = view.benchmark.as_mut().expect("benchmark mode");
                assert_eq!(
                    *bench.display.get_or_insert(display),
                    display,
                    "benchmark window changed display"
                );
                bench.samples.push(Sample {
                    arrival_ms: (started - bench.epoch).as_secs_f64() * 1000.,
                    renderer_ms,
                    next_frame_ms,
                });
                bench.frame = None;
                bench.schedule(cx);
            });
        });
    }
}
