//! Foreground review of an existing workspace before regular desktop services start.
mod smoke;
use crate::ui;
use gpui::{
    App, Application, Bounds, Context, Entity, FontWeight, Global, PromptLevel, SharedString,
    Window, WindowBounds, WindowOptions, div, prelude::*, px, relative, rems, size,
};
use gpui_component::{
    ActiveTheme, Disableable,
    button::{Button, ButtonVariants},
    checkbox::Checkbox,
    input::{Input, InputState},
};
use lunport_service::desktop_core::{
    DesktopCore,
    startup::{MigrationReceipt, PendingMigration, RecordsMigration, RecoveryCode, Review, Status},
};
pub(crate) use smoke::smoke;
use std::sync::Arc;

struct GateWindow(Option<gpui::AnyWindowHandle>);
impl Global for GateWindow {}

pub(crate) fn run(
    gate: Arc<RecordsMigration>,
    runtime: tokio::runtime::Runtime,
    host: bool,
) -> Result<(), String> {
    let app = Application::new();
    let handle = runtime.handle().clone();
    app.on_reopen(|cx| {
        if let Some(window) = cx.try_global::<GateWindow>().and_then(|g| g.0) {
            let _ = window.update(cx, |_, window, _| window.activate_window());
        } else {
            crate::connections::open(None, cx);
        }
    });
    app.run(move |cx| {
        gpui_component::init(cx);
        crate::terminal::bind_keys(cx);
        crate::workspace::bind_keys(cx);
        lunport_terminal_replay::quit_after_last_window_if(cx, crate::human_cli::should_quit);
        let bounds = Bounds::centered(None, size(px(680.), px(580.)), cx);
        let opened = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(gpui::TitlebarOptions {
                    title: Some("Review saved workspace".into()),
                    ..Default::default()
                }),
                ..crate::window_options()
            },
            |window, cx| {
                window.set_window_title("Review saved workspace");
                let view = cx.new(|cx| Migration::new(gate, handle, host, window, cx));
                let weak = view.downgrade();
                window.on_window_should_close(cx, move |_, cx| {
                    weak.read_with(cx, |view, _| !view.busy).unwrap_or(true)
                });
                cx.new(|cx| gpui_component::Root::new(view, window, cx))
            },
        );
        match opened {
            Ok(window) => {
                cx.set_global(GateWindow(Some(window.into())));
                cx.activate(true);
            }
            Err(e) => {
                eprintln!("Could not open the workspace review window: {e}");
                cx.quit();
            }
        }
    });
    drop(runtime);
    Ok(())
}

struct Migration {
    gate: Arc<RecordsMigration>,
    runtime: tokio::runtime::Handle,
    host: bool,
    status: Option<Status>,
    review: Option<Review>,
    compatible: bool,
    code: Option<Entity<InputState>>,
    error: Option<String>,
    receipt: Option<MigrationReceipt>,
    busy: bool,
    /// Whether the review is a preview on a disposable copy, which only reads it.
    preview: bool,
    /// What a preview's copy needs while the window is open, such as its folder, removed when the window closes.
    _keep: Vec<Box<dyn std::any::Any>>,
}

enum Job {
    Status,
    Refresh,
    Preview(Option<RecoveryCode>),
    Confirm(Review, String),
    Resume(PendingMigration, Option<RecoveryCode>),
    Enter,
}
enum ResultView {
    Status(Status),
    Review(Review),
    Receipt(MigrationReceipt),
    Enter(Arc<DesktopCore>),
}

impl Job {
    fn run(self, gate: &RecordsMigration) -> Result<ResultView, String> {
        match self {
            Job::Status => gate.status().map(ResultView::Status),
            Job::Refresh => gate.refresh().map(ResultView::Status),
            Job::Preview(words) => gate.preview(words).map(ResultView::Review),
            Job::Confirm(review, token) => {
                gate.confirm(review, &token, true).map(ResultView::Receipt)
            }
            Job::Resume(journal, words) => gate.resume(&journal, words).map(ResultView::Receipt),
            Job::Enter => gate.enter().map(ResultView::Enter),
        }
    }
}

impl Migration {
    fn new(
        gate: Arc<RecordsMigration>,
        runtime: tokio::runtime::Handle,
        host: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        cx.observe_window_activation(window, |this, window, cx| {
            if !window.is_window_active() {
                this.code = None;
                cx.notify();
            }
        })
        .detach();
        let mut view = Self {
            gate,
            runtime,
            host,
            status: None,
            review: None,
            compatible: false,
            error: None,
            receipt: None,
            code: None,
            busy: false,
            preview: false,
            _keep: Vec::new(),
        };
        view.start(Job::Status, window, cx);
        view
    }

    fn take_code(&mut self, cx: &App) -> Option<RecoveryCode> {
        self.code.take().and_then(|input| {
            let value = input.read(cx).value();
            (!value.trim().is_empty()).then(|| value.to_string().into())
        })
    }

    fn start(&mut self, job: Job, window: &mut Window, cx: &mut Context<Self>) {
        // A preview only reads its copy: it never migrates it, opens it or sends a recovery code anywhere.
        let writes = matches!(
            job,
            Job::Confirm(..) | Job::Resume(..) | Job::Enter | Job::Preview(Some(_))
        );
        if self.busy || (self.preview && writes) {
            return;
        }
        self.busy = true;
        self.error = None;
        let gate = self.gate.clone();
        let task = cx.background_executor().spawn(async move {
            let result = job.run(&gate);
            let status = if matches!(&result, Ok(ResultView::Receipt(_)) | Err(_)) {
                gate.status().ok()
            } else {
                None
            };
            (result, status)
        });
        cx.spawn_in(window, async move |view, cx| {
            let (result, status) = task.await;
            let _ = view.update_in(cx, |v, window, cx| {
                v.busy = false;
                if let Some(status) = status {
                    v.status = Some(status);
                }
                match result {
                    Err(e) => v.error = Some(e),
                    Ok(ResultView::Status(status)) => {
                        v.status = Some(status);
                        v.review = None;
                        v.compatible = false;
                        v.code = None;
                    }
                    Ok(ResultView::Review(review)) => {
                        v.review = Some(review);
                        v.compatible = false;
                    }
                    Ok(ResultView::Receipt(receipt)) => {
                        v.receipt = Some(receipt);
                        v.review = None;
                        v.code = None;
                    }
                    Ok(ResultView::Enter(core)) => {
                        let listener = match crate::human_cli::Listener::start(&core) {
                            Ok(listener) => listener,
                            Err(error) => {
                                v.status = None;
                                v.error = Some(format!("The migrated library could not start the desktop listener. Close and reopen Lunport. {error}"));
                                cx.notify();
                                return;
                            }
                        };
                        let source = crate::workspace::Source::Owned {
                            core: core.clone(),
                            runtime: v.runtime.clone(),
                        };
                        crate::settings::init(&source, cx);
                        crate::connections::init(source, cx);
                        listener.attach(v.host, cx);
                        crate::system::init(core, cx);
                        crate::connections::open(None, cx);
                        cx.global_mut::<GateWindow>().0 = None;
                        let gate_window = window.window_handle();
                        cx.defer(move |cx| {
                            let _ = gate_window.update(cx, |_, window, _| window.remove_window());
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn approve(
        &mut self,
        journal: Option<PendingMigration>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy {
            return;
        }
        let detail = if let Some(entry) = &journal {
            format!(
                "Continue the saved {} migration for {} hosts and {} keys.",
                entry.phase, entry.host_count, entry.key_count
            )
        } else if let Some(review) = &self.review {
            if !self.compatible || !review.preview().can_confirm {
                return;
            }
            format!(
                "Migrate {} hosts and {} keys from the reviewed source. Confirm that older clients have stopped or support Records.",
                review.preview().host_count,
                review.preview().key_count
            )
        } else {
            return;
        };
        let words = self.take_code(cx);
        let token = self.review.as_ref().map(|r| r.token().to_owned());
        let answer = window.prompt(
            PromptLevel::Warning,
            "Continue workspace migration?",
            Some(&detail),
            &["Cancel", "Continue"],
            cx,
        );
        self.busy = true;
        cx.spawn_in(window, async move |view, cx| {
            let yes = answer.await.ok() == Some(1);
            let _ = view.update_in(cx, |v, window, cx| {
                v.busy = false;
                if yes {
                    if let Some(journal) = journal {
                        v.start(Job::Resume(journal, words), window, cx);
                    } else if let (Some(review), Some(token)) = (v.review.take(), token) {
                        v.start(Job::Confirm(review, token), window, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

fn button(
    id: impl Into<gpui::ElementId>,
    text: &'static str,
    disabled: bool,
    cx: &mut Context<Migration>,
    click: impl Fn(&mut Migration, &mut Window, &mut Context<Migration>) + 'static,
) -> Button {
    ui::button(id, None, text)
        .disabled(disabled)
        .on_click(cx.listener(move |v, _, w, cx| click(v, w, cx)))
}

/// A line of the review in the muted colour.
fn muted(text: impl Into<SharedString>, cx: &App) -> gpui::Div {
    div()
        .flex_none()
        .text_size(rems(0.85))
        .line_height(relative(1.6))
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

// Laid out with the library's page blocks: the page's header over what the review found, a notice for a preview or a receipt,
// and the window's own actions in the bar at its foot.
impl Render for Migration {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.busy;
        let intro = self
            .status
            .as_ref()
            .filter(|s| s.can_preview() && self.review.is_none())
            .map(|_| SharedString::from("Review the saved OpenSSH workspace before copying hosts and keys into the library. The original OpenSSH files stay in place."));
        let mut form = ui::page("workspace-migration")
            .child(ui::page_header("Review saved workspace", None, intro, None, cx));
        if busy {
            form = form.child(muted("Working…", cx));
        }
        if let Some(e) = &self.error {
            form = form.child(ui::alert(e.escape_debug().to_string(), None, cx).flex_none());
        }
        if let Some(receipt) = &self.receipt {
            form = form.child(ui::notice(cx).flex_none().child(format!(
                "Migration {} · {}",
                receipt.migration_id, receipt.phase
            )));
        }
        if let Some(s) = &self.status {
            if let Some(reason) = &s.reason {
                form = form.child(muted(reason.escape_debug().to_string(), cx));
            }
            if let Some(review) = &self.review {
                let p = review.preview();
                let mut summary = ui::notice(cx)
                    .flex_none()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(format!(
                                "{} hosts · {} keys · {} spaces",
                                p.host_count,
                                p.key_count,
                                p.selected_space_ids.len()
                            )),
                    )
                    .child(
                        div()
                            .text_size(rems(0.75))
                            .font_family(ui::mono(cx))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!(
                                "Source {} · account schema {} · SHA256 {}",
                                p.source_kind, p.account_schema, p.source_digest
                            )),
                    );
                for d in &p.diagnostics {
                    summary = summary.child(
                        div().text_size(rems(0.75)).font_family(ui::mono(cx)).child(format!(
                            "{} {} {}",
                            d.code.escape_debug(),
                            d.host_id.as_deref().unwrap_or("").escape_debug(),
                            d.space_id.as_deref().unwrap_or("").escape_debug()
                        )),
                    );
                }
                form = form.child(summary);
                let mut actions = div().flex_none().flex().flex_wrap().items_center().gap(rems(0.5));
                if p.can_confirm {
                    form = form.child(
                        div().flex_none().child(
                            Checkbox::new("migration-compatibility")
                                .disabled(busy)
                                .checked(self.compatible)
                                .label("Older clients have stopped or support the Records format")
                                .on_click(cx.listener(|v, checked, _, cx| {
                                    v.compatible = *checked;
                                    cx.notify();
                                })),
                        ),
                    );
                    actions = actions.child(
                        button(
                            "confirm",
                            "Confirm migration…",
                            busy || !self.compatible,
                            cx,
                            |v, w, cx| v.approve(None, w, cx),
                        )
                        .primary(),
                    );
                }
                form = form.child(actions.child(
                    button("back", "Discard preview", busy, cx, |v, _, cx| {
                        v.review = None;
                        v.compatible = false;
                        v.code = None;
                        cx.notify();
                    })
                    .outline(),
                ));
            } else {
                if s.can_preview() {
                    form = form.child(
                        div().flex_none().flex().child(
                            button("preview", "Preview saved workspace", busy, cx, |v, w, cx| {
                                let words = v.take_code(cx);
                                v.start(Job::Preview(words), w, cx);
                            })
                            .primary(),
                        ),
                    );
                }
                if !s.pending.is_empty() {
                    let mut list = ui::table(cx).flex_none();
                    let last = s.pending.len() - 1;
                    for (index, item) in s.pending.iter().enumerate() {
                        let journal = item.clone();
                        list = list.child(
                            ui::table_row(
                                SharedString::from(format!("pending-{}", item.migration_id)),
                                index == last,
                                cx,
                            )
                            .child(ui::cell().flex_1().child(format!(
                                "{} · {} · {} hosts · {} keys",
                                item.migration_id, item.phase, item.host_count, item.key_count
                            )))
                            .child(
                                ui::cell().flex_none().child(
                                    button(
                                        SharedString::from(format!("resume-{}", item.migration_id)),
                                        "Resume migration…",
                                        busy || item.phase == "invalid",
                                        cx,
                                        move |v, w, cx| v.approve(Some(journal.clone()), w, cx),
                                    )
                                    .outline(),
                                ),
                            ),
                        );
                    }
                    form = form.child(list);
                }
                if s.can_preview() || !s.pending.is_empty() {
                    if let Some(input) = &self.code {
                        form = form.child(
                            ui::field(
                                "Sync recovery code",
                                ui::field_size(Input::new(input).disabled(busy)),
                            )
                            .flex_none()
                            .max_w(rems(28.)),
                        );
                    } else {
                        form = form.child(
                            div().flex_none().flex().child(
                                button(
                                    "use-code",
                                    "Enter an existing sync code…",
                                    busy,
                                    cx,
                                    |v, w, cx| {
                                        let input = cx.new(|cx| InputState::new(w, cx).masked(true));
                                        input.update(cx, |input, cx| input.focus(w, cx));
                                        v.code = Some(input);
                                        cx.notify();
                                    },
                                )
                                .outline(),
                            ),
                        );
                    }
                }
                if s.ready() {
                    form = form.child(
                        div().flex_none().flex().child(
                            button("open-library", "Open library", busy, cx, |v, w, cx| {
                                v.start(Job::Enter, w, cx)
                            })
                            .primary(),
                        ),
                    );
                }
            }
        }
        let bar = ui::action_bar(
            "",
            div()
                .child(
                    button("refresh", "Recheck saved workspace", busy, cx, |v, w, cx| {
                        v.start(Job::Refresh, w, cx)
                    })
                    .outline(),
                )
                .child(
                    button("leave", "Close", busy, cx, |_, window, _| window.remove_window())
                        .outline(),
                ),
            cx,
        )
        .px(rems(ui::PAGE_INSET));
        let theme = cx.theme();
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(div().flex_1().min_h_0().child(form))
            .child(bar)
    }
}

/// The review of a saved workspace on a disposable copy, as the preview shows it. What it is asked to migrate is that copy, never
/// the profile's own files.
#[cfg(debug_assertions)]
pub(crate) fn preview(cx: &mut App) {
    let opened = lunport_service::desktop_core::startup::isolated_migration_smoke().and_then(
        |(gate, directory, _)| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|error| error.to_string())?;
            let handle = runtime.handle().clone();
            let bounds = Bounds::centered(None, size(px(680.), px(580.)), cx);
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: Some(gpui::TitlebarOptions {
                        title: Some("Review saved workspace".into()),
                        ..Default::default()
                    }),
                    ..crate::window_options()
                },
                |window, cx| {
                    window.set_window_title("Review saved workspace");
                    let view = cx.new(|cx| {
                        let mut view = Migration::new(gate, handle, false, window, cx);
                        view.preview = true;
                        // The copy and its runtime last as long as the window.
                        view._keep = vec![Box::new(directory), Box::new(runtime)];
                        view
                    });
                    cx.new(|cx| gpui_component::Root::new(view, window, cx))
                },
            )
            .map_err(|error| error.to_string())
        },
    );
    match opened {
        Ok(handle) => {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
        }
        Err(error) => eprintln!("Could not open the preview of the workspace review: {error}"),
    }
}
