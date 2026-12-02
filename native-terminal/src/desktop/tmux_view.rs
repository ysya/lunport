use crate::{
    backend::{Event, Session, TmuxSession},
    terminal::TerminalView,
    tmux_control::{Control, Pane, Snapshot, Split, Update, Window as TmuxWindow},
};
use gpui::{prelude::*, *};
use std::{
    cell::RefCell,
    collections::HashMap,
    path::{Path, PathBuf},
    rc::Rc,
    time::Duration,
};

mod terminate;
pub use terminate::SessionTerminated;

#[derive(Clone)]
enum Source {
    Backend(PathBuf),
    #[cfg(feature = "owned-core")]
    Owned(std::sync::Arc<lunport_service::desktop_core::DesktopCore>),
}

struct Port {
    awaiting_approval: bool,
    session: Option<Session>,
    control: Control,
    error: Option<String>,
}

impl Port {
    fn command(
        &mut self,
        f: impl FnOnce(&mut Control) -> Result<Vec<u8>, String>,
    ) -> Result<(), String> {
        if self.awaiting_approval {
            return Err("Authentication is pending".into());
        }
        let Some(session) = &self.session else {
            return Ok(());
        };
        let result = self.control.dispatch(f, |bytes| session.input(bytes));
        if let Err(reason) = &result {
            self.error = Some(reason.clone());
        }
        result
    }
}

struct PaneView {
    terminal: Entity<TerminalView>,
    size: (u16, u16),
    error: Option<String>,
}

pub struct TmuxView {
    port: Rc<RefCell<Port>>,
    host: Option<(Source, String)>,
    #[cfg(feature = "owned-core")]
    approval: Option<Entity<crate::approval::ApprovalView>>,
    focus: FocusHandle,
    status: String,
    sessions: Option<Vec<TmuxSession>>,
    snapshot: Option<Snapshot>,
    panes: HashMap<String, PaneView>,
    pending_captures: HashMap<String, usize>,
    opened: bool,
    focus_on_attach: bool,
    focus_window: Option<String>,
    layout_from_pane: Option<String>,
    rendered_pane: Option<(String, Entity<TerminalView>)>,
    ended: bool,
    // A question about ending a window or the session is waiting for its answer.
    ending: bool,
    detach_warning: bool,
    tasks: Vec<Task<()>>,
    viewport: Option<(u16, u16)>,
}

impl TmuxView {
    fn blank(cx: &mut Context<Self>) -> Self {
        Self {
            port: Rc::new(RefCell::new(Port {
                awaiting_approval: false,
                session: None,
                control: Control::new(),
                error: None,
            })),
            host: None,
            #[cfg(feature = "owned-core")]
            approval: None,
            focus: cx.focus_handle(),
            status: "Looking up remote tmux sessions…".into(),
            sessions: None,
            snapshot: None,
            panes: HashMap::new(),
            pending_captures: HashMap::new(),
            opened: false,
            focus_on_attach: false,
            focus_window: None,
            layout_from_pane: None,
            rendered_pane: None,
            ended: false,
            ending: false,
            detach_warning: false,
            tasks: Vec::new(),
            viewport: None,
        }
    }

    pub fn open(backend: &Path, host_id: &str, cx: &mut Context<Self>) -> Self {
        Self::connect(Source::Backend(backend.into()), host_id, cx)
    }

    #[cfg(feature = "owned-core")]
    pub fn open_owned(
        core: std::sync::Arc<lunport_service::desktop_core::DesktopCore>,
        host_id: &str,
        cx: &mut Context<Self>,
    ) -> Self {
        Self::connect(Source::Owned(core), host_id, cx)
    }

    fn connect(source: Source, host_id: &str, cx: &mut Context<Self>) -> Self {
        let mut this = Self::blank(cx);
        let result = match &source {
            Source::Backend(path) => Session::open_tmux(path, host_id),
            #[cfg(feature = "owned-core")]
            Source::Owned(core) => Session::open_owned_tmux(core.clone(), host_id),
        };
        this.host = Some((source, host_id.into()));
        match result {
            Err(error) => this.finish(error),
            Ok((session, events)) => {
                this.port.borrow_mut().session = Some(session);
                this.tasks.push(cx.spawn(async move |view, cx| {
                    while let Ok(first) = events.recv().await {
                        let result = view.update(cx, |this, cx| {
                            for event in std::iter::once(first)
                                .chain(std::iter::from_fn(|| events.try_recv().ok()).take(15))
                            {
                                this.receive(event, cx);
                                if this.ended {
                                    break;
                                }
                            }
                            this.ended
                        });
                        if result.unwrap_or(true) {
                            return;
                        }
                        if !events.is_empty() {
                            cx.background_executor()
                                .timer(Duration::from_millis(1))
                                .await;
                        }
                    }
                    let _ = view.update(cx, |this, cx| {
                        this.finish("Remote tmux transport closed.".into());
                        cx.notify();
                    });
                }));
                this.tasks.push(cx.spawn(async move |view, cx| {
                    loop {
                        cx.background_executor()
                            .timer(Duration::from_millis(250))
                            .await;
                        if view
                            .update(cx, |this, cx| {
                                if !this.opened {
                                    return this.ended;
                                }
                                let changes = this.port.borrow_mut().control.tick();
                                this.apply(changes, cx);
                                this.ended
                            })
                            .unwrap_or(true)
                        {
                            break;
                        }
                    }
                }));
            }
        }
        this
    }

    fn finish(&mut self, reason: String) {
        self.ended = true;
        #[cfg(feature = "owned-core")]
        {
            self.approval = None;
        }
        self.status = reason;
        self.sessions = None;
        self.port.borrow_mut().session = None;
    }

    pub fn may_end_on_detach(&self) -> bool {
        self.detach_warning && !self.ended
    }

    pub fn ended(&self) -> bool {
        self.ended
    }

    fn active(&self) -> Option<&TmuxWindow> {
        let snapshot = self.snapshot.as_ref()?;
        snapshot
            .windows
            .iter()
            .find(|w| w.id == snapshot.active_window_id)
    }

    pub fn active_terminal(&self) -> Option<&Entity<TerminalView>> {
        self.panes
            .get(&self.active()?.active_pane_id)
            .map(|pane| &pane.terminal)
    }

    pub fn focus(&self, window: &mut Window, cx: &App) {
        if let Some(terminal) = self.active_terminal() {
            terminal.read(cx).focus(window);
        } else {
            self.focus.focus(window);
        }
    }

    pub fn pane_focused(&self, window: &Window, cx: &App) -> bool {
        self.panes
            .values()
            .any(|pane| pane.terminal.read(cx).is_focused(window))
    }

    pub fn is_focused(&self, window: &Window, cx: &App) -> bool {
        self.focus.contains_focused(window, cx)
    }

    fn receive(&mut self, event: Event, cx: &mut Context<Self>) {
        match event {
            #[cfg(feature = "owned-core")]
            Event::Prompt(prompt) => {
                self.port.borrow_mut().awaiting_approval = prompt.is_some();
                self.approval = prompt.map(|prompt| {
                    let port = Rc::downgrade(&self.port);
                    cx.new(|_| {
                        crate::approval::ApprovalView::new(*prompt, move |p, value| {
                            let port = port.upgrade().ok_or("Terminal ended")?;
                            port.borrow()
                                .session
                                .as_ref()
                                .ok_or("Terminal ended")?
                                .answer_prompt(p, value)
                        })
                    })
                });
            }
            Event::Opened => {
                self.opened = true;
                self.port.borrow_mut().control = Control::new();
                self.status = "Waiting for tmux…".into();
            }
            Event::Status(message) => self.status = message,
            Event::Ended(message) | Event::Lost(message) => self.finish(message),
            Event::TmuxSessions(sessions) => {
                self.status = if sessions.is_empty() {
                    "No remote sessions."
                } else {
                    "Choose a remote session."
                }
                .into();
                self.sessions = Some(sessions);
            }
            Event::Output(bytes) => {
                let changes = self.port.borrow_mut().control.feed(&bytes);
                self.apply(changes, cx);
            }
        }
        cx.notify();
    }

    fn command(&self, f: impl FnOnce(&mut Control) -> Result<Vec<u8>, String>) {
        let _ = self.port.borrow_mut().command(f);
    }

    fn apply(&mut self, changes: Vec<Update>, cx: &mut Context<Self>) {
        for change in changes {
            match change {
                Update::Topology => self.command(Control::snapshot),
                Update::Snapshot(model) => {
                    self.status = model.session_name.clone();
                    self.detach_warning = model.destroy_unattached;
                    self.snapshot = Some(model);
                    self.sync_panes(cx);
                }
                Update::Capture(id, bytes) => {
                    if finish_capture(&mut self.pending_captures, &id)
                        && let Some(pane) = self.panes.get(&id).filter(|pane| pane.error.is_none())
                    {
                        pane.terminal.update(cx, |v, cx| v.restore(&bytes, cx));
                    }
                }
                Update::Output(id, bytes) => {
                    if !self.pending_captures.contains_key(&id)
                        && let Some(pane) = self.panes.get(&id).filter(|pane| pane.error.is_none())
                    {
                        pane.terminal.update(cx, |v, cx| v.output(&bytes, cx));
                    }
                }
                Update::CaptureError(id, reason) => {
                    if finish_capture(&mut self.pending_captures, &id)
                        && let Some(pane) = self.panes.get_mut(&id)
                    {
                        pane.error = Some(reason);
                    }
                }
                Update::SnapshotError(reason) => {
                    self.finish(format!("Unable to read the remote tmux layout: {reason}"));
                    cx.notify();
                    break;
                }
                Update::Error(reason) => {
                    self.layout_from_pane = None;
                    self.status = reason;
                }
                Update::SessionEnded => cx.emit(SessionTerminated),
                Update::Exit(reason) => {
                    self.finish(reason);
                    cx.notify();
                    break;
                }
            }
            cx.notify();
        }
        let error = self.port.borrow_mut().error.take();
        if let Some(reason) = error.filter(|_| !self.ended) {
            self.layout_from_pane = None;
            self.status = reason;
            cx.notify();
        }
    }

    fn sync_panes(&mut self, cx: &mut Context<Self>) {
        let panes: Vec<_> = self
            .active()
            .into_iter()
            .flat_map(|w| &w.panes)
            .filter(|p| p.visible)
            .cloned()
            .collect();
        self.panes.retain(|id, _| panes.iter().any(|p| &p.id == id));
        for Pane {
            id, width, height, ..
        } in panes
        {
            let port = self.port.clone();
            let target = id.clone();
            let pane = self.panes.entry(id.clone()).or_insert_with(|| PaneView {
                terminal: cx.new(|cx| {
                    TerminalView::new(
                        move |bytes| {
                            let _ = port.borrow_mut().command(|c| c.send_input(&target, bytes));
                        },
                        |_, _| {},
                        cx,
                    )
                }),
                size: (0, 0),
                error: None,
            });
            if pane.size != (width, height) {
                pane.size = (width, height);
                pane.terminal
                    .update(cx, |v, cx| v.set_remote_grid(width, height, cx));
                if self.host.is_some() {
                    self.request_capture(&id);
                }
            }
        }
    }

    fn request_capture(&mut self, id: &str) {
        if let Some(pane) = self.panes.get_mut(id) {
            match self.port.borrow_mut().command(|c| c.capture(id)) {
                Ok(()) => {
                    pane.error = None;
                    *self.pending_captures.entry(id.to_owned()).or_default() += 1;
                }
                Err(reason) => pane.error = Some(reason),
            }
        }
    }

    pub fn smoke(cx: &mut Context<Self>) -> Self {
        let mut this = Self::blank(cx);
        this.apply(
            vec![
                Update::Snapshot(Snapshot {
                    session_name: "Preview".into(),
                    destroy_unattached: false,
                    active_window_id: "@0".into(),
                    windows: vec![TmuxWindow {
                        id: "@0".into(),
                        name: "shell".into(),
                        index: 0,
                        active_pane_id: "%0".into(),
                        width: 81,
                        height: 24,
                        panes: (0..2)
                            .map(|i| Pane {
                                id: format!("%{i}"),
                                left: i * 41,
                                top: 0,
                                width: 40,
                                height: 24,
                                visible: true,
                                active: i == 0,
                            })
                            .collect(),
                    }],
                }),
                Update::Output("%0".into(), b"Left pane\r\n$ ".to_vec()),
                Update::Output("%1".into(), b"Right pane\r\n$ ".to_vec()),
            ],
            cx,
        );
        this
    }

    fn choose(&mut self, row: Option<TmuxSession>, window: &mut Window, cx: &mut Context<Self>) {
        let result = {
            let port = self.port.borrow();
            let Some(session) = &port.session else { return };
            if let Some(row) = row {
                self.detach_warning = row.destroy_unattached;
                session.attach(&row)
            } else {
                let name = fresh_name(self.sessions.as_deref().unwrap_or_default());
                session.create(&name)
            }
        };
        match result {
            Ok(()) => {
                self.focus.focus(window);
                self.focus_on_attach = true;
                self.sessions = None;
                self.status = "Opening remote session…".into();
            }
            Err(error) => self.status = error,
        }
        cx.notify();
    }
}

// Earlier output already belongs to the capture. A later capture supersedes
// an outstanding one when a pane is resized or its window is revisited.
fn finish_capture(pending: &mut HashMap<String, usize>, id: &str) -> bool {
    let Some(count) = pending.get_mut(id) else {
        return false;
    };
    *count -= 1;
    if *count == 0 {
        pending.remove(id);
        return true;
    }
    false
}

fn should_focus_pane(
    current: &str,
    previous: Option<(&str, bool)>,
    requested: bool,
    owns_focus: bool,
) -> bool {
    (requested && owns_focus) || previous.is_some_and(|(id, focused)| id != current && focused)
}

fn fresh_name(sessions: &[TmuxSession]) -> String {
    (1..)
        .map(|i| format!("lunport-{i}"))
        .find(|name| sessions.iter().all(|s| &s.name != name))
        .unwrap()
}

fn button(
    colors: crate::settings::Palette,
    id: impl Into<ElementId>,
    text: String,
    selected: bool,
    click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .tab_index(0)
        .cursor_pointer()
        .px_2()
        .py_1()
        .rounded_sm()
        .when(selected, |d| d.bg(rgb(colors.selected)))
        .focus(|d| d.bg(rgb(colors.selected)))
        .hover(|d| d.bg(rgb(colors.hover)))
        .child(text)
        .on_click(click)
}

impl Render for TmuxView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        #[cfg(feature = "owned-core")]
        if let Some(approval) = &self.approval {
            return div().size_full().child(approval.clone());
        }
        if !self.ended
            && let Some(active) = self.active()
        {
            let current = active.active_pane_id.clone();
            let requested_window = self.focus_window.as_deref() == Some(active.id.as_str());
            let layout_changed = self
                .layout_from_pane
                .as_ref()
                .is_some_and(|pane| pane != &current);
            if layout_changed {
                self.layout_from_pane = None;
            }
            if requested_window {
                self.focus_window = None;
            }
            let owns_focus = self.focus.is_focused(window);
            let previous = self
                .rendered_pane
                .as_ref()
                .map(|(id, pane)| (id.as_str(), pane.read(cx).is_focused(window)));
            let requested =
                std::mem::take(&mut self.focus_on_attach) || requested_window || layout_changed;
            if should_focus_pane(&current, previous, requested, owns_focus) {
                self.focus(window, cx);
            }
            self.rendered_pane = self
                .panes
                .get(&current)
                .map(|pane| (current, pane.terminal.clone()));
        }
        let colors = crate::settings::palette(cx);
        let font_size = crate::settings::terminal_style(cx).font_size;
        let mut root = div()
            .size_full()
            .flex()
            .flex_col()
            .track_focus(&self.focus)
            .child(div().px_2().child(self.status.clone()));
        if self.detach_warning {
            root = root.child("This remote session may end when its last client detaches.");
        }
        if self.ended {
            if let Some((backend, host)) = self.host.clone() {
                root = root.child(button(
                    colors,
                    "tmux-retry",
                    "Reload remote sessions".into(),
                    false,
                    cx.listener(move |this, _, _, cx| {
                        *this = Self::connect(backend.clone(), &host, cx);
                        cx.notify();
                    }),
                ));
            }
            return root;
        }
        if let Some(sessions) = &self.sessions {
            let mut picker = div().id("tmux-picker").overflow_y_scroll();
            for (i, row) in sessions.iter().enumerate() {
                let row = row.clone();
                let label = if row.destroy_unattached {
                    format!("{} · may end on detach", row.name)
                } else {
                    row.name.clone()
                };
                picker = picker.child(button(
                    colors,
                    ("tmux-session", i),
                    label,
                    false,
                    cx.listener(move |this, _, window, cx| {
                        this.choose(Some(row.clone()), window, cx)
                    }),
                ));
            }
            return root.child(picker.child(button(
                colors,
                "new-tmux",
                format!("Create {}", fresh_name(sessions)),
                false,
                cx.listener(|this, _, window, cx| this.choose(None, window, cx)),
            )));
        }
        let Some(model) = &self.snapshot else {
            return root;
        };
        let mut tabs = div().id("tmux-windows").flex().overflow_x_scroll();
        for (i, w) in model.windows.iter().enumerate() {
            let id = w.id.clone();
            tabs = tabs.child(button(
                colors,
                ("tmux-window", i),
                format!("{} {}", w.index, w.name),
                id == model.active_window_id,
                cx.listener(move |this, _, window, cx| {
                    if this
                        .port
                        .borrow_mut()
                        .command(|c| c.select_window(&id))
                        .is_ok()
                    {
                        this.focus.focus(window);
                        this.focus_window = Some(id.clone());
                        cx.notify();
                    }
                }),
            ));
        }
        let Some(active) = self.active() else {
            return root.child(tabs);
        };
        let mut actions = div().flex().flex_wrap().gap_1().flex_shrink_0();
        for (id, label, split) in [
            ("new-window", "New window", None),
            (
                "split-horizontal",
                "Split horizontally",
                Some(Split::Horizontal),
            ),
            ("split-vertical", "Split vertically", Some(Split::Vertical)),
        ] {
            actions = actions.child(button(
                colors,
                id,
                label.into(),
                false,
                cx.listener(move |this, _, window, cx| {
                    if this.layout_from_pane.is_some() {
                        return;
                    }
                    let Some(active) = this.active() else { return };
                    if !this
                        .snapshot
                        .as_ref()
                        .is_some_and(|s| s.can_extend_layout(active, split.is_some()))
                    {
                        this.status = "The tmux layout is at its supported capacity.".into();
                        cx.notify();
                        return;
                    }
                    let pane = active.active_pane_id.clone();
                    let result = this.port.borrow_mut().command(|c| match split {
                        Some(direction) => c.split_pane(&pane, direction),
                        None => c.new_window(),
                    });
                    match result {
                        Ok(()) => {
                            this.layout_from_pane = Some(pane);
                            this.focus.focus(window);
                        }
                        Err(reason) => this.status = reason,
                    }
                    cx.notify();
                }),
            ));
        }
        actions = actions.child(button(
            colors,
            "find-pane",
            "Find in pane".into(),
            false,
            cx.listener(|this, _, window, cx| {
                if let Some(terminal) = this.active_terminal() {
                    terminal.update(cx, |view, cx| view.open_search(window, cx));
                }
            }),
        ));
        for (id, label, session) in [
            ("terminate-window", "Terminate window…", false),
            ("terminate-session", "Terminate session…", true),
        ] {
            actions = actions.child(button(
                colors,
                id,
                label.into(),
                false,
                cx.listener(move |this, _, window, cx| this.request_end(session, window, cx)),
            ));
        }
        let mut area = div()
            .relative()
            .flex_1()
            .min_h_0()
            .overflow_hidden()
            .bg(rgb(colors.border));
        if self.host.is_some() {
            let entity = cx.weak_entity();
            area = area.child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, cx| {
                        let cols = ((f32::from(bounds.size.width)
                            / crate::paint::cell_advance(window, font_size))
                        .floor() as u16)
                            .clamp(1, 1000);
                        let rows = ((f32::from(bounds.size.height) / (font_size * 1.35)).floor()
                            as u16)
                            .clamp(1, 500);
                        if bounds.size.width > px(0.) && bounds.size.height > px(0.) {
                            let entity = entity.clone();
                            cx.defer(move |cx| {
                                let _ = entity.update(cx, |this, _| {
                                    if !this.ended
                                        && this.viewport != Some((cols, rows))
                                        && this
                                            .port
                                            .borrow_mut()
                                            .command(|c| c.resize(cols, rows))
                                            .is_ok()
                                    {
                                        this.viewport = Some((cols, rows));
                                    }
                                });
                            });
                        }
                    },
                )
                .absolute()
                .size_full(),
            );
        }
        for pane in active.panes.iter().filter(|p| p.visible) {
            let Some(view) = self.panes.get(&pane.id) else {
                continue;
            };
            let x = |n: u16| relative(f32::from(n) / f32::from(active.width));
            let y = |n: u16| relative(f32::from(n) / f32::from(active.height));
            let id = pane.id.clone();
            let contents = if let Some(reason) = &view.error {
                let target = id.clone();
                div()
                    .p_2()
                    .child(format!("Unable to load pane: {reason}"))
                    .child(button(
                        colors,
                        SharedString::from(format!("reload-{id}")),
                        "Reload pane".into(),
                        false,
                        cx.listener(move |this, _, _, cx| {
                            this.request_capture(&target);
                            cx.notify();
                        }),
                    ))
                    .into_any_element()
            } else {
                view.terminal.clone().into_any_element()
            };
            area = area.child(
                div()
                    .absolute()
                    .left(x(pane.left))
                    .top(y(pane.top))
                    .w(x(pane.width))
                    .h(y(pane.height))
                    .overflow_hidden()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, _| this.command(|c| c.select_pane(&id))),
                    )
                    .child(contents),
            );
        }
        root.child(actions).child(tabs).child(area)
    }
}

#[cfg(test)]
mod tests {
    use super::{TmuxSession, finish_capture, fresh_name, should_focus_pane};
    #[test]
    fn focus_follows_active_pane_only_from_the_requesting_control_or_previous_terminal() {
        assert!(should_focus_pane("%2", None, true, true));
        assert!(!should_focus_pane("%2", None, true, false));
        assert!(should_focus_pane("%2", Some(("%1", true)), false, false));
        assert!(!should_focus_pane("%2", Some(("%1", false)), false, false));
        assert!(!should_focus_pane("%2", Some(("%2", true)), false, false));
    }
    use std::collections::HashMap;
    #[test]
    fn only_the_last_requested_capture_replaces_the_screen() {
        let mut pending = HashMap::from([("%0".to_owned(), 2), ("%1".to_owned(), 1)]);
        assert!(!finish_capture(&mut pending, "%0"));
        assert!(pending.contains_key("%0"));
        assert!(finish_capture(&mut pending, "%1"));
        assert!(finish_capture(&mut pending, "%0"));
        assert!(!finish_capture(&mut pending, "%0"));
        assert!(pending.is_empty());
    }
    #[test]
    fn generated_name_skips_existing_sessions() {
        let session = TmuxSession {
            id: "$0".into(),
            name: "lunport-1".into(),
            created: "1".into(),
            server: "1:1".into(),
            destroy_unattached: false,
        };
        assert_eq!(fresh_name(&[session]), "lunport-2");
    }
}
