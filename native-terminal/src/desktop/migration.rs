//! Foreground review of an existing workspace before regular desktop services start.
use crate::i18n::{message, tr};
mod smoke;
use crate::ui;
use gpui::{
    App, Application, Bounds, Context, Div, Entity, FontWeight, Global, SharedString,
    Window, WindowBounds, WindowOptions, div, prelude::*, px, relative, rems, size,
};
use gpui_component::{
    ActiveTheme, Disableable,
    button::{Button, ButtonVariants},
    checkbox::Checkbox,
    input::{Input, InputEvent, InputState},
};
use lunport_service::desktop_core::{
    DesktopCore,
    startup::{MigrationReceipt, PendingMigration, RecordsMigration, RecoveryCode, Review, Status},
};
pub(crate) use smoke::smoke;
use std::sync::Arc;

const WINDOW_TITLE: &str = "Migrate your saved workspace";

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
                    title: Some(tr(WINDOW_TITLE).into()),
                    ..Default::default()
                }),
                ..crate::window_options()
            },
            |window, cx| {
                window.set_window_title(tr(WINDOW_TITLE));
                let view = cx.new(|cx| Migration::new(gate, handle, host, None, window, cx));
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
    panel: bool,
    source_details: bool,
    pending_error: bool,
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
    Pending,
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
            Job::Status | Job::Pending => gate.status().map(ResultView::Status),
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
        status: Option<Status>,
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
            status,
            review: None,
            compatible: false,
            panel: false,
            source_details: false,
            pending_error: false,
            error: None,
            receipt: None,
            code: None,
            busy: false,
            preview: false,
            _keep: Vec::new(),
        };
        if view.status.is_none() {
            view.start(Job::Status, window, cx);
        }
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
        let refreshing = matches!(job, Job::Refresh);
        let pending = matches!(job, Job::Pending);
        self.busy = true;
        if pending {
            self.pending_error = false;
        } else {
            self.error = None;
        }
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
                    Err(_) if pending => v.pending_error = true,
                    Err(e) => v.error = Some(e),
                    Ok(ResultView::Status(status)) => {
                        v.status = Some(status);
                        v.pending_error = false;
                        if refreshing {
                            v.clear_draft();
                        }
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
                                v.error = Some(message("The migrated library could not start the desktop listener. Close and reopen Lunport. {0}", &[&error]));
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

    fn clear_draft(&mut self) {
        self.review = None;
        self.compatible = false;
        self.source_details = false;
        self.code = None;
        self.receipt = None;
    }

    fn confirm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.preview || !self.compatible
            || !self.review.as_ref().is_some_and(|review| review.preview().can_confirm)
        {
            return;
        }
        if let Some(review) = self.review.take() {
            let token = review.token().to_owned();
            self.start(Job::Confirm(review, token), window, cx);
        }
    }

    fn resume(&mut self, journal: PendingMigration, window: &mut Window, cx: &mut Context<Self>) {
        if !self.busy && !self.preview {
            let words = self.take_code(cx);
            self.start(Job::Resume(journal, words), window, cx);
        }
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

impl Migration {
    fn landing(&self, cx: &mut Context<Self>) -> Div {
        let pending = self.status.as_ref().is_some_and(|status| !status.pending.is_empty());
        let open = if pending { tr("Review pending migrations") } else { tr("Preview migration") };
        let ready = self.status.as_ref().is_some_and(Status::ready);
        div().size_full().flex().items_center().justify_center().p(rems(1.5))
            .child(div().max_w(rems(31.)).flex().flex_col().items_center().gap(rems(1.))
                .child(div().text_size(rems(1.55)).font_weight(FontWeight::SEMIBOLD).child(tr("Your existing workspace")))
                .child(muted(tr("Lunport now keeps hosts, keys and Groups in its own library. Preview the saved OpenSSH workspace, then copy its hosts and keys into the library; the original files stay where they are."), cx).text_center())
                .child(if ready {
                    button("open-library", tr("Open library"), self.busy, cx, |view, window, cx| view.start(Job::Enter, window, cx)).primary()
                } else {
                    button("open-review", open, self.busy, cx, |view, _, cx| {
                        view.panel = true;
                        cx.notify();
                    }).primary()
                })
                .child(button("retry-workspace", tr("Retry"), self.busy, cx, |view, window, cx| view.start(Job::Refresh, window, cx)).outline())
                .children(self.status.as_ref().and_then(|status| status.reason.as_deref())
                    .map(|reason| muted(crate::ai_request::reveal(reason), cx).text_center()))
                .children(self.error.as_ref().map(|error| ui::alert(crate::ai_request::reveal(error), None, cx))))
    }

    fn code_input(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Entity<InputState> {
        self.code.get_or_insert_with(|| {
            let input = cx.new(|cx| InputState::new(window, cx).auto_grow(2, usize::MAX).soft_wrap(true));
            cx.subscribe(&input, |_, _, event, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            }).detach();
            input
        }).clone()
    }

    fn source_code(&mut self, label: &'static str, hint: &'static str, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let input = self.code_input(window, cx);
        let theme = cx.theme();
        let fill = match (self.busy, theme.mode.is_dark()) {
            (true, true) => theme.input.opacity(0.8),
            (true, false) => theme.input.opacity(0.5),
            (false, true) => theme.input.opacity(0.3),
            (false, false) => gpui::transparent_black(),
        };
        let control = Input::new(&input)
            .disabled(self.busy)
            .min_h(rems(4.27))
            .text_size(rems(0.875))
            .bg(fill);
        ui::field(label, control).child(ui::hint(hint, cx))
    }

    fn review_fields(&self, review: &Review, cx: &mut Context<Self>) -> Div {
        let p = review.preview();
        let mut section = ui::section(tr("Migration preview"), None, None, cx)
            .child(div().text_size(rems(0.875)).child(message("{0} hosts · {1} keys · {2} selected spaces", &[&p.host_count, &p.key_count, &p.selected_space_ids.len()])))
            .child(ui::hint(message("Saved source: {0} · Account format {1}", &[&crate::ai_request::reveal(&p.source_kind), &p.account_schema]), cx));
        if !p.diagnostics.is_empty() {
            section = section.child(div().text_size(rems(0.875)).font_weight(FontWeight::MEDIUM).child(tr("Preview notes")));
            for note in &p.diagnostics {
                let fragments = std::iter::once(crate::ai_request::reveal(&note.code).replace('_', " "))
                    .chain(note.host_id.as_ref().map(|id| message("Host {0}", &[&crate::ai_request::reveal(id)])))
                    .chain(note.space_id.as_ref().map(|id| message("Space {0}", &[&crate::ai_request::reveal(id)])))
                    .collect::<Vec<_>>();
                section = section.child(ui::hint(fragments.join(" · "), cx));
            }
        }
        section
            .when(!p.can_confirm, |section| section.child(ui::hint(
                tr("This preview cannot be confirmed. Resolve the listed issues and preview again."), cx,
            ).text_color(cx.theme().danger)))
            .child(ui::hint(tr("Migration uses saved settings. Save any edits before confirming. Existing sources are retained for recovery."), cx))
            .child(Checkbox::new("migration-compatibility")
                .disabled(self.busy || !p.can_confirm)
                .checked(self.compatible)
                .label(tr("I have saved my edits. The old apps are stopped or all participating devices use a compatible version."))
                .on_click(cx.listener(|view, checked, _, cx| {
                    view.compatible = *checked;
                    cx.notify();
                })))
            .child(button("migration-source-details", tr("Reviewed source details"), false, cx, |view, _, cx| {
                view.source_details = !view.source_details;
                cx.notify();
            }).ghost())
            .when(self.source_details, |section| {
                section.child(muted(message("Digest {0}", &[&p.source_digest]), cx).font_family(ui::mono(cx)))
                    .children(p.selected_space_ids.iter().map(|id| muted(message("Space {0}", &[&id]), cx).font_family(ui::mono(cx))))
            })
            .child(ui::action_bar("", div()
                .child(button("back", tr("Cancel preview"), self.busy, cx, |view, _, cx| {
                    view.clear_draft();
                    cx.notify();
                }).outline())
                .child(button("confirm", tr("Confirm migration"), self.busy || !p.can_confirm || !self.compatible, cx, Self::confirm).primary()), cx)
                .px(px(0.)).bg(gpui::transparent_black()))
    }

    fn pending_migrations(&self, cx: &mut Context<Self>) -> Div {
        let refresh = button("refresh-pending", tr("Refresh pending migrations"), self.busy, cx, |view, window, cx| {
            view.start(Job::Pending, window, cx);
        }).outline();
        let section = ui::section(tr("Pending migrations"), None, Some(refresh.into_any_element()), cx);
        if self.pending_error {
            return section.child(ui::alert(tr("Pending migrations could not be read."), None, cx));
        }
        let Some(status) = &self.status else {
            return section.child(muted(tr("Loading pending migrations…"), cx));
        };
        if status.pending.is_empty() {
            return section.child(muted(tr("No pending migrations."), cx));
        }
        let border = cx.theme().border;
        let mut list = div().flex().flex_col().gap(rems(1.));
        for (index, item) in status.pending.iter().enumerate() {
            let journal = item.clone();
            let resume = button(
                SharedString::from(format!("resume-{}", item.migration_id)),
                tr("Resume migration"), self.busy || item.phase == "invalid", cx,
                move |view, window, cx| view.resume(journal.clone(), window, cx),
            ).outline().flex_none();
            list = list.child(
                div().flex().flex_wrap().items_start().justify_between()
                    .gap_x(rems(1.)).gap_y(rems(0.6)).py(rems(0.85))
                    .when(index > 0, |row| row.border_t_1().border_color(border))
                    .child(div().min_w_0()
                        .child(div().text_size(rems(0.75)).font_family(ui::mono(cx)).child(crate::ai_request::reveal(&item.migration_id)))
                        .child(ui::hint(message("{0} · {1} hosts · {2} keys", &[&crate::ai_request::reveal(&item.phase), &item.host_count, &item.key_count]), cx)))
                    .child(resume),
            );
        }
        section.child(list)
    }
}

impl Render for Migration {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (background, foreground) = (cx.theme().background, cx.theme().foreground);
        let root = div().size_full().bg(background).text_color(foreground);
        if !self.panel {
            return root.child(self.landing(cx));
        }
        let busy = self.busy;
        let complete = self.receipt.as_ref().is_some_and(|receipt| receipt.complete);
        let current = if self.receipt.is_some() { 2 } else if self.review.is_some() { 1 } else { 0 };
        let close = button("close-migration", tr("Close migration"), busy, cx, |view, _, cx| {
            view.clear_draft();
            view.panel = false;
            view.error = None;
            cx.notify();
        }).outline();
        let mut form = ui::page("workspace-migration")
            .child(ui::page_header(tr(WINDOW_TITLE), None,
                Some(tr("Preview the saved workspace to see how many hosts and keys it holds before starting migration. The preview is read-only.").into()),
                Some(div().child(close)), cx))
            .child(ui::workflow_steps(&[tr("Saved workspace"), tr("Review"), tr("Finish")], current, complete, cx));
        if let Some(error) = &self.error {
            form = form.child(ui::alert(crate::ai_request::reveal(error), None, cx).flex_none());
        }
        if let Some(receipt) = &self.receipt {
            let mut result = ui::notice(cx).flex_none()
                .child(div().font_weight(FontWeight::MEDIUM).child(if complete { tr("Migration completed") } else { tr("Migration pending") }))
                .child(ui::hint(format!("{} · {}", crate::ai_request::reveal(&receipt.phase), crate::ai_request::reveal(&receipt.migration_id)), cx));
            if !complete {
                result = result.child(ui::hint(tr("Migration progress is retained when this panel closes. Resume this operation to continue; closing does not undo completed steps."), cx));
                if let Some(journal) = self.status.as_ref().and_then(|status| {
                    status.pending.iter().find(|item| item.migration_id == receipt.migration_id && item.phase != "invalid")
                }).cloned() {
                    result = result.child(div().child(button("resume-receipt", tr("Resume migration"), busy, cx,
                        move |view, window, cx| view.resume(journal.clone(), window, cx)).primary()));
                }
            }
            form = form.child(result);
        }
        if let Some(review) = &self.review {
            form = form.child(self.review_fields(review, cx));
        } else if self.receipt.is_none() && self.status.as_ref().is_some_and(Status::can_preview) {
            form = form.child(ui::section(tr("Saved workspace"), None, None, cx)
                .child(self.source_code(tr("Sync code (optional)"), tr("Leave this blank to preview the stored account. Supply a code for an older account or if the stored code is unavailable."), window, cx))
                .child(ui::action_bar("", div()
                    .child(button("clear-code", tr("Clear code"), busy, cx, |view, _, cx| {
                        view.clear_draft();
                        view.error = None;
                        cx.notify();
                    }).outline())
                    .child(button("preview", if busy { tr("Preparing preview…") } else { tr("Preview migration") }, busy, cx, |view, window, cx| {
                        let words = view.take_code(cx);
                        view.start(Job::Preview(words), window, cx);
                    }).primary()), cx).px(px(0.)).bg(gpui::transparent_black())));
        }
        if self.receipt.as_ref().is_some_and(|receipt| !receipt.complete)
            || self.status.as_ref().is_some_and(|status| !status.pending.is_empty())
        {
            let field = self.source_code(tr("Migration recovery code (optional)"), tr("Supply the original sync code if this device no longer has the staged account key. It is used only for the selected resume operation."), window, cx);
            let empty = self.code.as_ref().is_none_or(|input| input.read(cx).value().is_empty());
            form = form.child(field.child(div().flex().child(button("clear-recovery", tr("Clear recovery code"), busy || empty, cx,
                |view, _, cx| { view.code = None; cx.notify(); }).outline())));
        }
        form = form.child(self.pending_migrations(cx));
        if self.status.as_ref().is_some_and(Status::ready) {
            form = form.child(div().child(button("open-library", tr("Open library"), busy, cx, |view, window, cx| view.start(Job::Enter, window, cx)).primary()));
        }
        root.child(form)
    }
}

/// The review of a saved workspace on a disposable copy, as the preview shows it. What it is asked to migrate is that copy, never
/// the profile's own files.
#[cfg(debug_assertions)]
pub(crate) fn preview(state: &str, cx: &mut App) {
    let landing = state == "workspace-landing";
    let pending = state == "workspace-recovery-code";
    let sample_code = state == "workspace-code" || pending;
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
                        title: Some(tr(WINDOW_TITLE).into()),
                        ..Default::default()
                    }),
                    ..crate::window_options()
                },
                |window, cx| {
                    window.set_window_title(tr(WINDOW_TITLE));
                    let view = cx.new(|cx| {
                        let status = pending.then(smoke::pending_fixture);
                        let mut view = Migration::new(gate, handle, false, status, window, cx);
                        view.preview = true;
                        view.panel = !landing;
                        if sample_code {
                            view.code_input(window, cx).update(cx, |input, cx| {
                                input.set_value("Example recovery text only\nNo account or device is attached.", window, cx);
                            });
                        }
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
