use crate::i18n::{message, tr};
use crate::{
    backend::{Event, Session, TmuxSession, validate_tmux_session_name},
    terminal::TerminalView,
    tmux_control::{Control, Pane, Snapshot, Split, Update, Window as TmuxWindow},
    workspace::reconnect::{self, Next, Recovery},
};
use gpui::{prelude::*, *};
use gpui_component::input::{InputEvent, InputState};
#[cfg(feature = "owned-core")]
use lunport_service::desktop_core::recent::{TmuxIdentity, TmuxWorkspace};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

mod location;
mod pane_actions;
mod render;
mod terminate;
mod window_actions;
pub(crate) use render::spinner;
pub use terminate::WorkspaceClosed;
use location::Location;

const MISSING_RESUME: &str = "The tmux session you were using is no longer available.";

/// The person asked to leave the session from the status bar: the tab closes the way its own close does.
pub struct DetachRequested;
impl EventEmitter<DetachRequested> for TmuxView {}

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
            return Err(tr("Authentication is pending").into());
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
    dead: Rc<Cell<bool>>,
    error: Option<String>,
}

pub struct TmuxView {
    port: Rc<RefCell<Port>>,
    host: Option<(Source, String)>,
    /// The saved host this view shows, also when it has no connection of its own to reopen.
    host_id: Option<String>,
    /// The window of the question the connection is waiting on, open while this is held.
    #[cfg(feature = "owned-core")]
    approval: Option<Entity<crate::terminal::question::Asked>>,
    focus: FocusHandle,
    status: String,
    health: crate::link::Health,
    sessions: Option<Vec<TmuxSession>>,
    name_input: Option<Entity<InputState>>,
    name_error: Option<&'static str>,
    rename: Option<window_actions::Rename>,
    resume_unavailable: bool,
    snapshot: Option<Snapshot>,
    location: Location,
    #[cfg(feature = "owned-core")]
    remembered: Option<TmuxWorkspace>,
    #[cfg(feature = "owned-core")]
    workspace_active: bool,
    panes: HashMap<String, PaneView>,
    pending_captures: HashMap<String, usize>,
    opened: bool,
    /// Whether the attached session was added to the recent connections.
    recorded: bool,
    focus_on_attach: bool,
    focus_window: Option<String>,
    layout_from_pane: Option<String>,
    rendered_pane: Option<(String, Entity<TerminalView>)>,
    ended: bool,
    /// The session last identified by tmux, for reconnecting to that exact instance.
    target: Option<TmuxSession>,
    recovery: Recovery,
    retry: Option<Task<()>>,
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
            host_id: None,
            #[cfg(feature = "owned-core")]
            approval: None,
            focus: cx.focus_handle(),
            status: tr("Looking up remote tmux sessions…").into(),
            health: Default::default(),
            sessions: None,
            name_input: None,
            name_error: None,
            rename: None,
            resume_unavailable: false,
            snapshot: None,
            location: Location::default(),
            #[cfg(feature = "owned-core")]
            remembered: None,
            #[cfg(feature = "owned-core")]
            workspace_active: false,
            panes: HashMap::new(),
            pending_captures: HashMap::new(),
            opened: false,
            recorded: false,
            focus_on_attach: false,
            focus_window: None,
            layout_from_pane: None,
            rendered_pane: None,
            ended: false,
            target: None,
            recovery: Recovery::default(),
            retry: None,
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
        resume: Option<TmuxWorkspace>,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut this = Self::connect(Source::Owned(core), host_id, cx);
        if let Some(saved) = resume {
            this.location.switch_window(&saved.window_id);
            this.location.switch_pane(&saved.pane_id);
            this.target = Some(TmuxSession {
                id: saved.session.id,
                name: saved.session.name,
                created: saved.session.created,
                server: saved.session.server,
                destroy_unattached: false,
            });
            this.focus_on_attach = true;
        }
        this
    }

    #[cfg(feature = "owned-core")]
    pub(crate) fn matches_workspace(&self, host: &str, saved: &TmuxWorkspace) -> bool {
        (!self.ended || self.retry.is_some())
            && self.host_id.as_deref() == Some(host)
            && self.target.as_ref().is_some_and(|target| saved.session.matches(&target.id, &target.created, &target.server))
    }

    fn connect(source: Source, host_id: &str, cx: &mut Context<Self>) -> Self {
        let mut this = Self::blank(cx);
        let result = match &source {
            Source::Backend(path) => Session::open_tmux(path, host_id),
            #[cfg(feature = "owned-core")]
            Source::Owned(core) => Session::open_owned_tmux(core.clone(), host_id),
        };
        this.host = Some((source, host_id.into()));
        this.host_id = Some(host_id.into());
        match result {
            Err(error) => this.finish(error),
            Ok((session, events)) => {
                this.port.borrow_mut().session = Some(session);
                let port = Rc::downgrade(&this.port);
                this.tasks.push(cx.spawn(async move |view, cx| {
                    while let Ok(first) = events.recv().await {
                        let result = view.update(cx, |this, cx| {
                            if this.ended || port.as_ptr() != Rc::as_ptr(&this.port) {
                                return true;
                            }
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
                        if !this.ended && port.as_ptr() == Rc::as_ptr(&this.port) {
                            this.after_end(tr("Remote tmux transport closed.").into(), true, cx);
                        }
                    });
                }));
                let port = Rc::downgrade(&this.port);
                this.tasks.push(cx.spawn(async move |view, cx| {
                    loop {
                        cx.background_executor()
                            .timer(Duration::from_millis(250))
                            .await;
                        if view
                            .update(cx, |this, cx| {
                                if this.ended || port.as_ptr() != Rc::as_ptr(&this.port) {
                                    return true;
                                }
                                if !this.opened {
                                    return false;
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
        self.rename = None;
        self.port.borrow_mut().session = None;
    }

    fn after_end(&mut self, reason: String, retryable: bool, cx: &mut Context<Self>) {
        self.finish(reason);
        match self.recovery.ended(retryable, crate::settings::auto_reconnect(cx), Instant::now()) {
            Next::Stay => {}
            Next::Retry(number, delay) => {
                self.status = reconnect::waiting(number);
                let port = Rc::downgrade(&self.port);
                self.retry = Some(cx.spawn(async move |view, cx| {
                    let renewed = reconnect::wait(delay, cx.background_executor()).await;
                    let _ = view.update(cx, |this, cx| {
                        if !this.ended || port.as_ptr() != Rc::as_ptr(&this.port) {
                            return;
                        }
                        if let Some(retry) = this.retry.take() {
                            retry.detach();
                            if renewed {
                                this.recovery.renew();
                            }
                            if crate::settings::auto_reconnect(cx) {
                                this.restart(true, false, cx);
                            } else {
                                this.stop_retrying(cx);
                            }
                        }
                    });
                }));
            }
        }
        cx.notify();
    }

    fn restart(&mut self, automatic: bool, choose_again: bool, cx: &mut Context<Self>) {
        let Some((source, host)) = self.host.clone() else { return };
        let mut next = Self::connect(source, &host, cx);
        next.focus = self.focus.clone();
        next.focus_on_attach = true;
        if !choose_again {
            next.target = self.target.take();
            next.location = self.snapshot.as_ref().map(|model| self.location.for_reconnect(model))
                .unwrap_or_else(|| self.location.clone());
        }
        #[cfg(feature = "owned-core")]
        { next.workspace_active = self.workspace_active; }
        if automatic && !next.ended {
            next.recovery = self.recovery;
            next.status = next.recovery.reconnecting();
        }
        *self = next;
        cx.notify();
    }

    fn stop_retrying(&mut self, cx: &mut Context<Self>) {
        self.retry = None;
        self.recovery.stop();
        self.finish(tr("Disconnected").into());
        cx.notify();
    }

    pub fn may_end_on_detach(&self) -> bool {
        self.detach_warning && !self.ended
    }

    pub fn ended(&self) -> bool {
        self.ended
    }

    pub(crate) fn link(&self) -> crate::link::Link {
        self.health.link
    }

    /// Whether the connection waits on the person's answer to a question in its own window.
    pub(crate) fn asking(&self) -> bool {
        #[cfg(feature = "owned-core")]
        return self.approval.is_some();
        #[cfg(not(feature = "owned-core"))]
        false
    }

    fn active(&self) -> Option<&TmuxWindow> {
        self.location.window(self.snapshot.as_ref()?)
    }

    pub fn active_terminal(&self) -> Option<&Entity<TerminalView>> {
        if self.ended {
            return None;
        }
        self.panes
            .get(self.location.pane(self.active()?))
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
                self.approval = None;
                self.approval = prompt.map(|prompt| {
                    let port = Rc::downgrade(&self.port);
                    crate::terminal::question::ask(
                        *prompt,
                        move |p, value| {
                            let port = port.upgrade().ok_or(tr("Terminal ended"))?;
                            port.borrow()
                                .session
                                .as_ref()
                                .ok_or(tr("Terminal ended"))?
                                .answer_prompt(p, value)
                        },
                        cx,
                    )
                });
            }
            Event::Opened => {
                self.opened = true;
                self.recovery.opened(Instant::now());
                self.port.borrow_mut().control = Control::new();
                self.status = tr("Loading tmux workspace…").into();
            }
            Event::Link(link) => self.health.measured(link, Instant::now()),
            Event::Status(warning) if self.snapshot.is_some() => self.health.warn(warning, Instant::now()),
            Event::Status(message) => self.status = message,
            Event::Ended(message) => self.after_end(message, false, cx),
            Event::Lost(message) => self.after_end(message, true, cx),
            Event::TmuxSessions(sessions) => self.discover_sessions(sessions, cx),
            Event::Output(bytes) => {
                self.health.heard(Instant::now());
                let changes = self.port.borrow_mut().control.feed(&bytes);
                self.apply(changes, cx);
            }
        }
        cx.notify();
    }

    fn discover_sessions(&mut self, sessions: Vec<TmuxSession>, cx: &mut Context<Self>) {
        self.resume_unavailable = false;
        let mut unavailable = None;
        self.status = if sessions.is_empty() { tr("No remote sessions.") } else { tr("Choose a remote session.") }.into();
        if let Some(target) = self.target.take() {
            if let Some(row) = sessions.iter().find(|row| same_session(&target, row)) {
                let attached = self
                    .port
                    .borrow()
                    .session
                    .as_ref()
                    .ok_or_else(|| tr("The tmux connection has ended.").to_owned())
                    .and_then(|session| session.attach(row));
                match attached {
                    Ok(()) => {
                        self.detach_warning = row.destroy_unattached;
                        self.target = Some(target);
                        self.status = tr("Attaching to tmux…").into();
                        return;
                    }
                    Err(error) => self.status = error,
                }
            } else {
                self.resume_unavailable = true;
                unavailable = Some(target);
            }
            self.location = Location::default();
            self.recovery.stop();
        }
        self.sessions = Some(sessions);
        #[cfg(feature = "owned-core")]
        self.read_remembered(unavailable, cx);
        #[cfg(not(feature = "owned-core"))]
        let _ = (unavailable, cx);
    }

    #[cfg(feature = "owned-core")]
    fn read_remembered(&mut self, unavailable: Option<TmuxSession>, cx: &mut Context<Self>) {
        let Some((Source::Owned(core), host)) = &self.host else { return };
        let (core, host) = (core.clone(), host.clone());
        let read = cx.background_executor().spawn(async move {
            let unavailable = unavailable.as_ref().map(tmux_identity);
            if let Some(session) = &unavailable {
                let _ = core.forget_tmux_workspace(&host, session);
            }
            core.recent_tmux_workspace(&host).ok().flatten().filter(|saved| {
                unavailable.as_ref().is_none_or(|session| {
                    !saved.session.matches(&session.id, &session.created, &session.server)
                })
            })
        });
        self.tasks.push(cx.spawn(async move |view, cx| {
            let remembered = read.await;
            let _ = view.update(cx, |view, cx| {
                if view.sessions.is_some() && !view.ended {
                    view.remembered = remembered;
                    cx.notify();
                }
            });
        }));
    }

    #[cfg(feature = "owned-core")]
    pub(crate) fn workspace_active(&self) -> bool {
        self.workspace_active
    }

    #[cfg(feature = "owned-core")]
    pub(crate) fn set_workspace_active(&mut self, active: bool, cx: &mut Context<Self>) {
        self.workspace_active = active;
        self.remember_workspace(true, cx);
    }

    #[cfg(feature = "owned-core")]
    fn remember_workspace(&mut self, activated: bool, cx: &mut Context<Self>) {
        if self.ended || !self.workspace_active {
            return;
        }
        let (Some((Source::Owned(core), host)), Some(session), Some(window)) = (&self.host, &self.target, self.active()) else {
            return;
        };
        let mut workspace = TmuxWorkspace {
            session: tmux_identity(session),
            window_id: window.id.clone(),
            pane_id: self.location.pane(window).to_owned(),
            updated_at: 0,
        };
        if !activated && self.remembered.as_ref().is_some_and(|last| {
            last.session == workspace.session && last.window_id == workspace.window_id && last.pane_id == workspace.pane_id
        }) {
            return;
        }
        let (core, host) = (core.clone(), host.clone());
        workspace.touch();
        self.remembered = Some(workspace.clone());
        cx.background_executor().spawn(async move {
            let _ = core.remember_tmux_workspace(&host, workspace);
        }).detach();
    }

    /// Adds the host to the recent connections once its first session is attached. The record is optional, and a view without
    /// a connection of its own, as a preview's, records nothing.
    fn remember_connection(&self, cx: &mut Context<Self>) {
        #[cfg(feature = "owned-core")]
        if let Some((Source::Owned(core), host)) = &self.host {
            let (core, host) = (core.clone(), host.clone());
            cx.background_executor()
                .spawn(async move {
                    let _ = core.record_connection(&host);
                })
                .detach();
        }
        #[cfg(not(feature = "owned-core"))]
        let _ = cx;
    }

    fn command(&self, f: impl FnOnce(&mut Control) -> Result<Vec<u8>, String>) {
        let _ = self.port.borrow_mut().command(f);
    }

    fn apply(&mut self, changes: Vec<Update>, cx: &mut Context<Self>) {
        for change in changes {
            match change {
                Update::Topology => {
                    self.command(Control::subscribe_pane_state);
                    self.command(Control::snapshot);
                }
                Update::Snapshot(model) => {
                    let attached = TmuxSession {
                        id: model.session_id.clone(),
                        name: model.session_name.clone(),
                        created: model.session_created.clone(),
                        server: model.server.clone(),
                        destroy_unattached: model.destroy_unattached,
                    };
                    if self.target.as_ref().is_some_and(|target| !same_session(target, &attached)) {
                        self.after_end(tr("The selected tmux session changed before it could be opened.").into(), false, cx);
                        break;
                    }
                    self.target = Some(attached);
                    if !std::mem::replace(&mut self.recorded, true) {
                        self.remember_connection(cx);
                    }
                    if self.refusal().is_none() {
                        self.status = model.session_name.clone();
                    }
                    self.detach_warning = model.destroy_unattached;
                    if let Some(id) = self.focus_window.as_ref().filter(|id| model.windows.iter().any(|window| &window.id == *id)) {
                        self.location.switch_window(id);
                    }
                    self.location.reconcile(&model);
                    self.snapshot = Some(model);
                    self.sync_panes(cx);
                    #[cfg(feature = "owned-core")]
                    self.remember_workspace(false, cx);
                }
                Update::NewWindow(id) => self.focus_window = Some(id),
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
                    self.after_end(message("Unable to read the remote tmux layout: {0}", &[&reason]), false, cx);
                    break;
                }
                Update::Error(reason) => {
                    self.layout_from_pane = None;
                    self.focus_window = None;
                    self.status = reason;
                }
                Update::CloseWorkspace => {
                    self.finish(tr("Disconnected").into());
                    cx.emit(WorkspaceClosed);
                    break;
                }
                Update::Exit(reason) => {
                    self.after_end(reason, false, cx);
                    break;
                }
            }
            cx.notify();
        }
        let error = self.port.borrow_mut().error.take();
        if let Some(reason) = error.filter(|_| !self.ended) {
            self.layout_from_pane = None;
            self.health.warn(reason, Instant::now());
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
            id, width, height, dead, ..
        } in panes
        {
            let port = self.port.clone();
            let target = id.clone();
            let pane = self.panes.entry(id.clone()).or_insert_with(|| {
                let dead = Rc::new(Cell::new(dead));
                let input_dead = dead.clone();
                PaneView {
                    terminal: cx.new(|cx| {
                        TerminalView::new(
                            move |bytes| {
                                if !input_dead.get() {
                                    let _ = port.borrow_mut().command(|c| c.send_input(&target, bytes));
                                }
                            },
                            |_, _| {},
                            cx,
                        )
                    }),
                    size: (0, 0),
                    dead,
                    error: None,
                }
            });
            let resized = pane.size != (width, height);
            let changed_state = pane.dead.replace(dead) != dead;
            if resized {
                pane.size = (width, height);
                pane.terminal
                    .update(cx, |v, cx| v.set_remote_grid(width, height, cx));
            }
            if (resized || changed_state) && self.host.is_some() {
                self.request_capture(&id);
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
                    session_id: "$0".into(),
                    session_name: "Preview".into(),
                    session_created: "1".into(),
                    server: "1:1".into(),
                    destroy_unattached: false,
                    active_window_id: "@0".into(),
                    windows: vec![TmuxWindow {
                        id: "@0".into(),
                        name: "shell".into(),
                        index: 0,
                        active_pane_id: "%0".into(),
                        width: 81,
                        height: 24,
                        zoomed: false,
                        panes: (0..2)
                            .map(|i| Pane {
                                id: format!("%{i}"),
                                left: i * 41,
                                top: 0,
                                width: 40,
                                height: 24,
                                visible: true,
                                active: i == 0,
                                dead: false,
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

    /// Exercises the connection-loss and cancellation paths on the synthetic tmux session.
    pub(crate) fn smoke_reconnect(&mut self, cx: &mut Context<Self>) {
        self.receive(Event::Opened, cx);
        self.receive(Event::Link(crate::link::Link { round_trip_ms: None, silent_secs: 6 }), cx);
        assert!(self.link().silent() && self.attached());
        self.receive(Event::Status("Terminal input is busy or closed".into()), cx);
        assert_eq!(self.error(), Some("Terminal input is busy or closed"));
        self.receive(Event::Lost("Connection lost".into()), cx);
        assert!(self.ended && self.retry.is_some());
        assert_eq!(self.status, "Waiting to reconnect (attempt 1)");
        self.stop_retrying(cx);
        assert!(self.ended && self.retry.is_none() && !self.recovery.retrying());
        assert_eq!(self.status, "Disconnected");
    }

    /// The synthetic session after a transport loss, with a retry that stays waiting.
    #[cfg(all(debug_assertions, feature = "owned-core"))]
    pub(crate) fn preview_waiting(&mut self, cx: &mut Context<Self>) {
        self.ended = true;
        let now = Instant::now();
        self.recovery.opened(now);
        if let Next::Retry(number, _) = self.recovery.ended(true, true, now) {
            self.status = reconnect::waiting(number);
            self.retry = Some(cx.spawn(async |_, _| std::future::pending::<()>().await));
        }
    }

    /// The synthetic session while its server answers after 38 ms, or not at all.
    #[cfg(all(debug_assertions, feature = "owned-core"))]
    pub(crate) fn preview_link(&mut self, silent: bool) {
        self.health.measured(crate::link::Link::preview(silent), Instant::now());
    }

    /// A session on `host_id` with two windows, the first split side by side, as the preview shows it without a connection.
    #[cfg(all(debug_assertions, feature = "owned-core"))]
    pub fn preview(host_id: &str, cx: &mut Context<Self>) -> Self {
        let mut this = Self::blank(cx);
        this.host_id = Some(host_id.into());
        let pane = |i: u16, left, width, active| Pane {
            id: format!("%{i}"),
            left,
            top: 0,
            width,
            height: 30,
            visible: true,
            active,
            dead: i == 1,
        };
        this.apply(
            vec![
                Update::Snapshot(Snapshot {
                    session_id: "$0".into(),
                    session_name: "main".into(),
                    session_created: "1".into(),
                    server: "1:1".into(),
                    destroy_unattached: false,
                    active_window_id: "@0".into(),
                    windows: vec![
                        TmuxWindow {
                            id: "@0".into(),
                            name: "app".into(),
                            index: 0,
                            active_pane_id: "%0".into(),
                            width: 121,
                            height: 30,
                            zoomed: false,
                            panes: vec![pane(0, 0, 60, true), pane(1, 61, 60, false)],
                        },
                        TmuxWindow {
                            id: "@1".into(),
                            name: "logs".into(),
                            index: 1,
                            active_pane_id: "%2".into(),
                            width: 121,
                            height: 30,
                            zoomed: false,
                            panes: vec![pane(2, 0, 121, true)],
                        },
                    ],
                }),
                Update::Output(
                    "%0".into(),
                    b"frank@web-1:~/app$ git log --oneline -3\r\n4f2c1a9 Release 1.8.2\r\n9b07e3d Rotate the session secret\r\nd81a6c0 Cache the price list\r\nfrank@web-1:~/app$ ".to_vec(),
                ),
                Update::Output(
                    "%1".into(),
                    b"frank@web-1:~$ tail -f /var/log/app/access.log\r\nGET /health 200 2ms\r\nGET /api/orders 200 41ms\r\nPOST /api/orders 201 63ms\r\n".to_vec(),
                ),
            ],
            cx,
        );
        this
    }

    fn name_input(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Entity<InputState> {
        self.name_input.get_or_insert_with(|| {
            let input = cx.new(|cx| InputState::new(window, cx).validate(|value, _| value.encode_utf16().count() <= 128));
            cx.subscribe_in(&input, window, |view, _, event: &InputEvent, window, cx| match event {
                InputEvent::Change => {
                    view.name_error = None;
                    cx.notify();
                }
                InputEvent::PressEnter { secondary: false } if view.sessions.is_some() => view.choose(None, window, cx),
                _ => {}
            }).detach();
            input
        }).clone()
    }

    fn choose(&mut self, row: Option<TmuxSession>, window: &mut Window, cx: &mut Context<Self>) {
        let name = if row.is_none() {
            let input = self.name_input(window, cx);
            let name = input.read(cx).value();
            if name.is_empty() {
                input.update(cx, |input, cx| input.focus(window, cx));
                return;
            }
            if let Err(error) = validate_tmux_session_name(&name) {
                self.name_error = Some(error);
                input.update(cx, |input, cx| input.focus(window, cx));
                cx.notify();
                return;
            }
            Some(name)
        } else {
            None
        };
        let result = {
            let port = self.port.borrow();
            // Preview fixtures have no transport, even when submitting a valid name.
            let Some(session) = &port.session else { return };
            if let Some(row) = &row {
                session.attach(row)
            } else if let Some(name) = name {
                session.create(&name)
            } else {
                return;
            }
        };
        match result {
            Ok(()) => {
                self.detach_warning = row.as_ref().is_some_and(|row| row.destroy_unattached);
                self.target = row;
                self.focus.focus(window);
                self.focus_on_attach = true;
                self.sessions = None;
                self.name_input = None;
                self.name_error = None;
                self.resume_unavailable = false;
                self.status = tr("Attaching to tmux…").into();
            }
            Err(error) => self.status = error,
        }
        cx.notify();
    }

    #[cfg(feature = "owned-core")]
    fn choose_remembered(&mut self, row: TmuxSession, saved: &TmuxWorkspace, window: &mut Window, cx: &mut Context<Self>) {
        self.choose(Some(row), window, cx);
        if self.sessions.is_none() {
            self.location.switch_window(&saved.window_id);
            self.location.switch_pane(&saved.pane_id);
        }
    }

    #[cfg(all(debug_assertions, feature = "owned-core"))]
    pub(crate) fn preview_picker(&mut self, state: &str) {
        let Some(mut session) = self.target.take() else { return };
        self.resume_unavailable = state == "tmux-resume-stale";
        self.remembered = (!self.resume_unavailable).then(|| TmuxWorkspace {
            session: tmux_identity(&session), window_id: "@0".into(), pane_id: "%1".into(), updated_at: 1,
        });
        if state != "tmux-picker" {
            session.created = "2".into();
        }
        self.snapshot = None;
        self.panes.clear();
        self.sessions = Some(vec![session]);
        self.status = "Choose a remote session.".into();
    }
}

#[cfg(feature = "owned-core")]
fn tmux_identity(session: &TmuxSession) -> TmuxIdentity {
    TmuxIdentity {
        id: session.id.clone(), name: session.name.clone(), created: session.created.clone(), server: session.server.clone(),
    }
}

fn same_session(first: &TmuxSession, second: &TmuxSession) -> bool {
    first.id == second.id && first.created == second.created && first.server == second.server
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

#[cfg(test)]
mod tests {
    use super::{TmuxSession, finish_capture, same_session, should_focus_pane};

    #[test]
    fn reconnect_uses_the_session_instance_even_when_renamed() {
        let current = TmuxSession {
            id: "$3".into(),
            name: "main".into(),
            created: "4".into(),
            server: "5:6".into(),
            destroy_unattached: false,
        };
        let mut discovered = current.clone();
        discovered.name = "logs".into();
        assert!(same_session(&current, &discovered));
        discovered.created = "7".into();
        assert!(!same_session(&current, &discovered));
        discovered.created = current.created.clone();
        discovered.server = "8:9".into();
        assert!(!same_session(&current, &discovered));
    }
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
}
