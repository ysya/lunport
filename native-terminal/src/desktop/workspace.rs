use crate::i18n::{message, tr};
#[cfg(feature = "owned-core")]
mod choices;
#[cfg(feature = "owned-core")]
mod cloud;
#[cfg(feature = "owned-core")]
mod connections;
#[cfg(feature = "owned-core")]
mod database_editor;
#[cfg(feature = "owned-core")]
mod database_ports;
#[cfg(feature = "owned-core")]
mod group_editor;
#[cfg(feature = "owned-core")]
mod host_files;
#[cfg(feature = "owned-core")]
mod key_repair;
#[cfg(feature = "owned-core")]
mod library_files;
#[cfg(feature = "owned-core")]
pub(crate) mod owned;
#[cfg(feature = "owned-core")]
pub(crate) mod pages;
#[cfg(feature = "owned-core")]
mod palette;
#[cfg(feature = "owned-core")]
mod polled;
#[cfg(all(debug_assertions, feature = "owned-core"))]
mod preview;
pub(crate) mod reconnect;
#[cfg(feature = "owned-core")]
mod records_editor;
mod render;
mod smoke;
mod terminal_chrome;
#[cfg(feature = "owned-core")]
mod sql_console;
#[cfg(feature = "owned-core")]
mod tunnels;
#[cfg(feature = "owned-core")]
pub(crate) mod sync;

#[cfg(feature = "owned-core")]
pub(crate) use group_editor::GroupEditor;
#[cfg(feature = "owned-core")]
pub(crate) use records_editor::{BindingFailed, Closed, Connect, Created, CreatedConnection, Edit, RecordsEditor, Saved, SsmDraft};
#[cfg(feature = "owned-core")]
pub(crate) use {
    database_editor::{
        DatabaseClosed, DatabaseEditor, DatabaseSaved, RdsDraft, RouteHost, has_password, kind_label, shown,
        tls_description, tls_label,
    },
    database_ports::{Action as PortAction, PortsDocument},
    tunnels::create_tunnel,
    cloud::{account_label, identity_label},
};

use super::{
    backend::{self, Event, Host, Session},
    databases::{self, Database},
    layout::{LIBRARY, Layout},
    terminal::TerminalView,
    tmux_view::TmuxView,
};
use gpui::{
    App, ClickEvent, Context, Entity, FocusHandle, KeyBinding, PromptLevel, SharedString, Task,
    Window, actions, div, prelude::*, px, rgb,
};
use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    rc::Rc,
};

const MAX_SHELLS: usize = 8;

actions!(native_workspace, [CloseTab, NextTab, PreviousTab, QuickConnect]);

pub fn bind_keys(cx: &mut App) {
    let close = if cfg!(target_os = "macos") {
        "cmd-w"
    } else {
        "ctrl-shift-w"
    };
    cx.bind_keys([
        KeyBinding::new(close, CloseTab, Some("Workspace")),
        KeyBinding::new("ctrl-tab", NextTab, Some("Workspace")),
        KeyBinding::new("ctrl-shift-tab", PreviousTab, Some("Workspace")),
    ]);
}

#[derive(Clone)]
pub enum Source {
    #[cfg(feature = "owned-core")]
    Owned {
        core: std::sync::Arc<lunport_service::desktop_core::DesktopCore>,
        runtime: tokio::runtime::Handle,
    },
    Backend(PathBuf),
    Smoke,
}

enum ShellLink {
    Broker(Session),
    Fixture(Vec<u8>),
}

struct TerminalPort {
    session: RefCell<Option<ShellLink>>,
    ready: Cell<bool>,
    #[cfg(feature = "owned-core")]
    awaiting_approval: Cell<bool>,
    dimensions: Cell<(u16, u16)>,
    errors: async_channel::Sender<String>,
}

impl TerminalPort {
    fn input(&self, bytes: &[u8]) {
        #[cfg(feature = "owned-core")]
        if self.awaiting_approval.get() {
            return;
        }
        if !self.ready.get() {
            return;
        }
        match self.session.borrow_mut().as_mut() {
            Some(ShellLink::Broker(session)) => self.report(session.input(bytes)),
            Some(ShellLink::Fixture(input)) => input.extend_from_slice(bytes),
            None => {}
        }
    }

    fn resize(&self, cols: u16, rows: u16) {
        self.dimensions.set((cols, rows));
        if self.ready.get()
            && let Some(ShellLink::Broker(session)) = self.session.borrow().as_ref()
        {
            self.report(session.resize(cols, rows));
        }
    }

    fn report(&self, result: Result<(), String>) {
        if let Err(error) = result {
            let _ = self.errors.try_send(error);
        }
    }
}

struct Shell {
    host_id: String,
    attempt: u64,
    view: Entity<TerminalView>,
    port: Rc<TerminalPort>,
    status: String,
    health: crate::link::Health,
    ended: bool,
    /// The connection dropped or failed rather than the shell ending on its own.
    failed: bool,
    recovery: reconnect::Recovery,
    // The wait before the next automatic attempt. Dropping it cancels the attempt.
    retry: Option<Task<()>>,
    /// Automatically reconnect as the person set it for this terminal, over the setting, until the tab closes.
    reconnects: Option<bool>,
    /// The window of the question the connection is waiting on, open while this is held.
    #[cfg(feature = "owned-core")]
    approval: Option<Entity<crate::terminal::question::Asked>>,
    _events: Option<Task<()>>,
    _errors: Task<()>,
}

enum Content {
    Shell(Shell),
    Tmux(Entity<TmuxView>),
    /// A saved database's details, shown where the database has no console to open.
    Database(String),
    #[cfg(feature = "owned-core")]
    Console(Entity<sql_console::SqlConsole>),
    #[cfg(feature = "owned-core")]
    ConsoleTable { owner: usize, view: Entity<sql_console::SqlConsole> },
    #[cfg(feature = "owned-core")]
    HostFiles(Entity<host_files::HostFiles>),
}

#[cfg(feature = "owned-core")]
impl Content {
    /// Whether the tab is in the middle of a file transfer, which closing it would cut short.
    fn busy(&self, cx: &App) -> bool {
        match self {
            Self::HostFiles(view) => view.read(cx).transferring(),
            _ => false,
        }
    }
}

struct Tab {
    id: usize,
    name: String,
    content: Content,
}

enum Library {
    Ready(backend::Catalog),
    Loading,
    Unavailable(String),
}

impl Library {
    fn hosts(&self) -> &[Host] {
        match self {
            Self::Ready(catalog) => &catalog.hosts,
            _ => &[],
        }
    }

    fn databases(&self) -> &[Database] {
        match self {
            Self::Ready(catalog) => &catalog.databases,
            _ => &[],
        }
    }
}

pub struct Workspace {
    source: Source,
    /// A preview shows synthetic sessions: no terminal it starts ever connects.
    #[cfg(all(debug_assertions, feature = "owned-core"))]
    previewing: bool,
    #[cfg(all(debug_assertions, feature = "owned-core"))]
    preview_terminal_options: bool,
    #[cfg(feature = "owned-core")]
    pending_connections: std::collections::VecDeque<crate::connections::Open>,
    window_handle: gpui::AnyWindowHandle,
    focus: FocusHandle,
    library: Library,
    #[cfg(feature = "owned-core")]
    records: Option<lunport_service::desktop_core::LibrarySnapshot>,
    refresh_pending: bool,
    notice: Option<String>,
    tabs: Vec<Tab>,
    next_id: usize,
    layout: Layout,
    confirming: bool,
    #[cfg(feature = "owned-core")]
    repairing_key: bool,
    /// Quick connect, while it is open over the window.
    #[cfg(feature = "owned-core")]
    palette: Option<palette::Palette>,
}

impl Workspace {
    /// The Workspace in the state the preview names after `workspace-`.
    #[cfg(all(debug_assertions, feature = "owned-core"))]
    pub(crate) fn preview(&mut self, state: &str, window: &mut Window, cx: &mut Context<Self>) {
        if state == "toast-stack" {
            use gpui_component::WindowExt;
            crate::identity::mcp_notice::preview(cx);
            for (hosts, groups) in [(21, 4), (2, 2)] {
                window.push_notification(library_files::saved_workspace_exported(hosts, groups).autohide(false), cx);
            }
        } else if state.starts_with("console") {
            sql_console::preview(self, state, window, cx);
        } else {
            // Terminal states answer whether they were one of theirs.
            let _ = self.preview_terminals(state, window, cx);
        }
    }

    pub fn new(source: Source, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window);
        let mut workspace = Self {
            source,
            #[cfg(all(debug_assertions, feature = "owned-core"))]
            previewing: false,
            #[cfg(all(debug_assertions, feature = "owned-core"))]
            preview_terminal_options: false,
            #[cfg(feature = "owned-core")]
            pending_connections: Default::default(),
            window_handle: window.window_handle(),
            focus,
            library: Library::Ready(backend::Catalog::default()),
            #[cfg(feature = "owned-core")]
            records: None,
            refresh_pending: false,
            notice: None,
            tabs: Vec::new(),
            next_id: 1,
            layout: Layout::default(),
            confirming: false,
            #[cfg(feature = "owned-core")]
            repairing_key: false,
            #[cfg(feature = "owned-core")]
            palette: None,
        };
        #[cfg(feature = "owned-core")]
        if let Source::Owned { core, .. } = &workspace.source {
            let mut changes = core.library_changes();
            cx.spawn(async move |workspace, cx| {
                while changes.changed().await.is_ok() {
                    if workspace.update(cx, |view, cx| view.refresh(cx)).is_err() {
                        break;
                    }
                }
            })
            .detach();
            crate::connections::sync_focus(cx);
            cx.observe_window_activation(window, move |workspace, window, cx| {
                crate::connections::sync_focus(cx);
                if window.is_window_active() {
                    crate::updates::activated(cx);
                    workspace.refresh(cx);
                }
            })
            .detach();
        }
        workspace.refresh(cx);
        workspace
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        if matches!(self.library, Library::Loading) {
            self.refresh_pending = true;
            return;
        }
        #[cfg(feature = "owned-core")]
        if let Source::Owned { core, .. } = &self.source {
            self.refresh_records(core.clone(), cx);
            return;
        }
        let Source::Backend(path) = &self.source else {
            self.library = Library::Ready(backend::Catalog {
                hosts: vec![Host {
                    id: "web-1".into(),
                    name: "web-1".into(),
                    address: "localhost".into(),
                }],
                databases: vec![databases::smoke_database()],
            });
            return;
        };
        let path = path.clone();
        self.library = Library::Loading;
        let read = cx
            .background_executor()
            .spawn(async move { backend::catalog(&path) });
        cx.spawn(async move |view, cx| {
            let catalog = read.await;
            let _ = view.update(cx, |this, cx| {
                this.library = match catalog {
                    Ok(catalog) => Library::Ready(catalog),
                    Err(error) => Library::Unavailable(error),
                };
                this.finish_refresh(cx);
            });
        })
        .detach();
        cx.notify();
    }

    fn finish_refresh(&mut self, cx: &mut Context<Self>) {
        if std::mem::take(&mut self.refresh_pending) {
            self.refresh(cx);
        }
        #[cfg(feature = "owned-core")]
        self.drain_connections(cx);
        cx.notify();
    }

    fn tab(&self, id: usize) -> Option<&Tab> {
        self.tabs.iter().find(|tab| tab.id == id)
    }

    fn shell(&self, id: usize) -> Option<&Shell> {
        match &self.tab(id)?.content {
            Content::Shell(shell) => Some(shell),
            _ => None,
        }
    }

    fn select(&mut self, id: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.layout.select(id);
        self.focus_tab(id, window, cx);
        cx.notify();
    }

    fn focus_tab(&self, id: usize, window: &mut Window, cx: &App) {
        match self.tab(id).map(|t| &t.content) {
            #[cfg(feature = "owned-core")]
            Some(Content::Console(view)) => view.read(cx).focus_document(false, window, cx),
            #[cfg(feature = "owned-core")]
            Some(Content::ConsoleTable { view, .. }) => view.read(cx).focus_document(true, window, cx),
            #[cfg(feature = "owned-core")]
            Some(Content::Shell(shell)) if shell.approval.is_some() => self.focus.focus(window),
            Some(Content::Shell(shell)) => shell.view.read(cx).focus(window),
            Some(Content::Tmux(view)) => view.read(cx).focus(window, cx),
            _ => self.focus.focus(window),
        }
    }

    fn terminal_focused(&self, id: usize, window: &Window, cx: &App) -> bool {
        match self.tab(id).map(|t| &t.content) {
            Some(Content::Shell(shell)) => shell.view.read(cx).is_focused(window),
            Some(Content::Tmux(view)) => view.read(cx).is_focused(window, cx),
            _ => false,
        }
    }

    fn confirm_disconnect(&self, id: usize, cx: &App) -> bool {
        match self.tab(id).map(|t| &t.content) {
            Some(Content::Shell(shell)) => {
                shell_end_question(ShellEnd::Close, !shell.ended, crate::settings::confirm_terminal_close(cx)).is_some()
            }
            Some(Content::Tmux(view)) => {
                !view.read(cx).ended() && view.read(cx).may_end_on_detach()
            }
            #[cfg(feature = "owned-core")]
            Some(Content::Console(view)) => view.read(cx).holds_work(cx),
            _ => false,
        }
    }

    fn cycle(&mut self, backward: bool, window: &mut Window, cx: &mut Context<Self>) {
        // The window lists only its sessions; "nothing chosen" is a place of its own only when nothing is open.
        let ids: Vec<_> = self
            .tabs
            .iter()
            .map(|t| t.id)
            .filter(|id| Some(*id) != self.layout.docked)
            .collect();
        if ids.is_empty() {
            return;
        }
        let current = ids
            .iter()
            .position(|id| *id == self.layout.active)
            .unwrap_or_default();
        let offset = if backward { ids.len() - 1 } else { 1 };
        self.select(ids[(current + offset) % ids.len()], window, cx);
    }

    /// Opens a saved database: its SQL console, or the tab of its details where it has none, which is a fixture library and a
    /// kind of database Lunport cannot query.
    fn open_database(&mut self, record_id: &str, window: &mut Window, cx: &mut Context<Self>) {
        #[cfg(feature = "owned-core")]
        if matches!(self.source, Source::Owned { .. })
            && self.library.databases().iter().any(|db| db.id == record_id && db.supports_console)
        {
            self.show_console(record_id, window, cx);
            return;
        }
        let Some(db) = self
            .library
            .databases()
            .iter()
            .find(|db| db.id == record_id)
        else {
            return;
        };
        let id = self
            .tabs
            .iter()
            .find(|tab| matches!(&tab.content, Content::Database(key) if key == &db.id))
            .map(|tab| tab.id)
            .unwrap_or_else(|| {
                let id = self.next_id;
                self.next_id += 1;
                self.tabs.push(Tab {
                    id,
                    name: db.name.clone(),
                    content: Content::Database(db.id.clone()),
                });
                id
            });
        self.select(id, window, cx);
    }

    fn has_terminal_space(&mut self, cx: &mut Context<Self>) -> bool {
        if self
            .tabs
            .iter()
            .filter(|t| matches!(t.content, Content::Shell(_) | Content::Tmux(_)))
            .count()
            < MAX_SHELLS
        {
            return true;
        }
        self.notice = Some(tr("Close a terminal before opening another (maximum 8).").into());
        cx.notify();
        false
    }

    fn open_tmux(&mut self, record_id: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.start_tmux(record_id, window, cx, |source, host, cx| match source {
            #[cfg(feature = "owned-core")]
            Source::Owned { core, .. } => TmuxView::open_owned(core.clone(), host, None, cx),
            Source::Backend(path) => TmuxView::open(path, host, cx),
            Source::Smoke => TmuxView::smoke(cx),
        });
    }

    #[cfg(feature = "owned-core")]
    fn resume_tmux(
        &mut self, host: &str, saved: lunport_service::desktop_core::recent::TmuxWorkspace,
        window: &mut Window, cx: &mut Context<Self>,
    ) {
        #[cfg(debug_assertions)]
        if self.previewing {
            return;
        }
        if let Some(tab) = self.tabs.iter().find(|tab| {
            matches!(&tab.content, Content::Tmux(view) if view.read(cx).matches_workspace(host, &saved))
        }) {
            self.select(tab.id, window, cx);
            return;
        }
        let Source::Owned { core, .. } = &self.source else { return };
        let core = core.clone();
        self.start_tmux(host, window, cx, |_, host, cx| TmuxView::open_owned(core, host, Some(saved), cx));
    }

    fn start_tmux(
        &mut self, record_id: &str, window: &mut Window, cx: &mut Context<Self>,
        open: impl FnOnce(&Source, &str, &mut Context<TmuxView>) -> TmuxView,
    ) {
        if !self.has_terminal_space(cx) {
            return;
        }
        let Some(host) = self
            .library
            .hosts()
            .iter()
            .find(|host| host.id == record_id)
        else {
            return;
        };
        let view = cx.new(|cx| open(&self.source, &host.id, cx));
        let id = self.next_id;
        self.next_id += 1;
        self.notice = None;
        cx.subscribe_in(
            &view,
            window,
            move |this, _, _: &crate::tmux_view::WorkspaceClosed, window, cx| {
                this.close(id, window, cx);
            },
        )
        .detach();
        cx.subscribe_in(
            &view,
            window,
            move |this, _, _: &crate::tmux_view::DetachRequested, window, cx| {
                this.request_close(id, window, cx);
            },
        )
        .detach();
        self.tabs.push(Tab {
            id,
            name: format!("{} · tmux", host.name),
            content: Content::Tmux(view),
        });
        self.select(id, window, cx);
    }

    /// Connects to the host as Connections and Quick connect ask: the shell already open on it comes forward, and a new one opens
    /// only when there is none. `tmux` opens tmux on it instead.
    #[cfg(feature = "owned-core")]
    fn connect_host(&mut self, id: &str, tmux: bool, window: &mut Window, cx: &mut Context<Self>) {
        let shells = self.tabs.iter().filter_map(|tab| match &tab.content {
            Content::Shell(shell) => Some((tab.id, shell.host_id.as_str(), shell.ended)),
            _ => None,
        });
        match host_opening(tmux, shells, id) {
            HostOpening::Show(tab) => self.select(tab, window, cx),
            HostOpening::Shell => self.open_shell(id, window, cx),
            HostOpening::Tmux => self.open_tmux(id, window, cx),
        }
    }

    fn open_shell(&mut self, record_id: &str, window: &mut Window, cx: &mut Context<Self>) {
        #[cfg(feature = "owned-core")]
        if let Source::Owned { core, .. } = &self.source
            && let Some((terminal, new_tab)) = crate::settings::external_terminal(cx)
        {
            let core = core.clone();
            let host = record_id.to_owned();
            let launch = cx.background_executor().spawn(async move { core.open_external_terminal(&host, terminal.as_deref(), new_tab) });
            let opened = record_id.to_owned();
            cx.spawn(async move |view, cx| {
                let result = launch.await;
                let _ = view.update(cx, |this, cx| {
                    if result.is_ok() {
                        this.remember_connection(&opened, cx);
                    }
                    this.notice = Some(result.err().unwrap_or_else(|| tr("Opened the external terminal.").into()));
                    cx.notify();
                });
            }).detach();
            return;
        }
        let Some(host) = self
            .library
            .hosts()
            .iter()
            .find(|host| host.id == record_id)
            .cloned()
        else {
            return;
        };
        if !self.has_terminal_space(cx) {
            return;
        }
        let id = self.next_id;
        let Some(shell) = self.start_shell(id, &host.id, 0, None, window, cx) else {
            return;
        };
        self.next_id += 1;
        self.tabs.push(Tab {
            id,
            name: host.name,
            content: Content::Shell(shell),
        });
        self.select(id, window, cx);
    }

    fn reconnect_shell(&mut self, id: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.restart_shell(id, false, window, cx);
    }

    fn start_shell(
        &mut self,
        id: usize,
        host_id: &str,
        attempt: u64,
        existing: Option<Entity<TerminalView>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Shell> {
        let (cols, rows) = self
            .shell(id)
            .map_or((80, 24), |shell| shell.port.dimensions.get());
        let opened = match &self.source {
            #[cfg(all(debug_assertions, feature = "owned-core"))]
            Source::Owned { .. } if self.previewing => None,
            #[cfg(feature = "owned-core")]
            Source::Owned { core, .. } => {
                Some(Session::open_owned(core.clone(), host_id, cols, rows))
            }
            Source::Backend(path) => Some(Session::open(path, host_id, cols, rows)),
            Source::Smoke => None,
        };
        let (session, events) = match opened {
            Some(Ok((session, events))) => (ShellLink::Broker(session), Some(events)),
            Some(Err(error)) => {
                self.notice = Some(error);
                cx.notify();
                return None;
            }
            None => (ShellLink::Fixture(Vec::new()), None),
        };
        self.notice = None;
        let (errors, error_rx) = async_channel::bounded(1);
        let port = Rc::new(TerminalPort {
            session: RefCell::new(Some(session)),
            ready: Cell::new(false),
            #[cfg(feature = "owned-core")]
            awaiting_approval: Cell::new(false),
            dimensions: Cell::new((cols, rows)),
            errors,
        });
        let input = port.clone();
        let resize = port.clone();
        let input = move |bytes: &[u8]| input.input(bytes);
        let resize = move |cols, rows| resize.resize(cols, rows);
        let terminal = if let Some(terminal) = existing {
            terminal.update(cx, |view, cx| view.reconnect(input, resize, cx));
            terminal
        } else {
            let terminal = cx.new(|cx| TerminalView::new(input, resize, cx));
            cx.subscribe_in(
                &terminal,
                window,
                move |this, _, _: &crate::terminal::Reconnect, window, cx| {
                    this.reconnect_shell(id, window, cx);
                },
            )
            .detach();
            terminal
        };
        let errors = cx.spawn(async move |view, cx| {
            while let Ok(error) = error_rx.recv().await {
                if view
                    .update(cx, |this, cx| {
                        this.receive(id, attempt, Event::Status(error), cx)
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let events = events.map(|events| {
            cx.spawn(async move |view, cx| {
                while let Ok(event) = events.recv().await {
                    let update = view.update(cx, |this, cx| {
                        let mut event = Some(event);
                        for _ in 0..8 {
                            let Some(next) = event.take().or_else(|| events.try_recv().ok()) else {
                                break;
                            };
                            let ended = matches!(next, Event::Ended(_) | Event::Lost(_));
                            this.receive(id, attempt, next, cx);
                            if ended {
                                return true;
                            }
                        }
                        false
                    });
                    if update.unwrap_or(true) {
                        return;
                    }
                    // Yield the UI executor to input between bursts of buffered terminal output.
                    if !events.is_empty() {
                        cx.background_executor()
                            .timer(std::time::Duration::from_millis(1))
                            .await;
                    }
                }
                let _ = view.update(cx, |this, cx| {
                    this.receive(
                        id,
                        attempt,
                        Event::Ended(tr("Terminal transport closed.").into()),
                        cx,
                    )
                });
            })
        });
        Some(Shell {
            host_id: host_id.to_owned(),
            attempt,
            view: terminal,
            port,
            status: tr("Connecting…").into(),
            health: Default::default(),
            ended: false,
            failed: false,
            recovery: Default::default(),
            retry: None,
            reconnects: None,
            #[cfg(feature = "owned-core")]
            approval: None,
            _events: events,
            _errors: errors,
        })
    }

    fn receive(&mut self, id: usize, attempt: u64, event: Event, cx: &mut Context<Self>) {
        let Some(Tab {
            content: Content::Shell(shell),
            ..
        }) = self.tabs.iter_mut().find(|t| t.id == id)
        else {
            return;
        };
        if shell.ended || shell.attempt != attempt {
            return;
        }
        let lost = matches!(event, Event::Lost(_));
        #[cfg(feature = "owned-core")]
        let opened = matches!(event, Event::Opened).then(|| shell.host_id.clone());
        match event {
            Event::Output(bytes) => {
                shell.view.update(cx, |view, cx| view.output(&bytes, cx));
                if !shell.health.heard(std::time::Instant::now()) {
                    return;
                }
            }
            Event::Link(link) => shell.health.measured(link, std::time::Instant::now()),
            #[cfg(feature = "owned-core")]
            Event::Prompt(prompt) => {
                shell.port.awaiting_approval.set(prompt.is_some());
                // An earlier question's window closes before the next one opens.
                shell.approval = None;
                shell.approval = prompt.map(|prompt| {
                    let port = Rc::downgrade(&shell.port);
                    crate::terminal::question::ask(
                        *prompt,
                        move |p, value| {
                            let port = port.upgrade().ok_or(tr("Terminal closed"))?;
                            let session = port.session.borrow();
                            let Some(ShellLink::Broker(session)) = session.as_ref() else {
                                return Err(tr("Terminal closed").into());
                            };
                            session.answer_prompt(p, value)
                        },
                        cx,
                    )
                });
            }
            Event::Opened => {
                shell.port.ready.set(true);
                let (cols, rows) = shell.port.dimensions.get();
                shell.port.resize(cols, rows);
                shell.status = tr("Connected").into();
                shell.recovery.opened(std::time::Instant::now());
            }
            Event::TmuxSessions(_) => {
                shell.status = tr("Unexpected tmux session list for an SSH shell.").into()
            }
            Event::Status(warning) if shell.port.ready.get() => shell.health.warn(warning, std::time::Instant::now()),
            Event::Status(status) => shell.status = status,
            Event::Ended(reason) | Event::Lost(reason) => {
                #[cfg(feature = "owned-core")]
                {
                    shell.approval = None;
                }
                shell.ended = true;
                // A connection that never opened failed, as one that dropped did.
                shell.failed = lost || !shell.port.ready.get();
                shell.view.update(cx, |view, cx| view.offer_reconnect(cx));
                shell.port.ready.set(false);
                shell.port.session.take();
                shell.status = reason;
                shell.after_end(id, lost, self.window_handle, cx);
            }
        }
        #[cfg(feature = "owned-core")]
        if let Some(host) = opened {
            self.remember_connection(&host, cx);
        }
        cx.notify();
    }

    /// Adds `host` to the recent connections once a connection to it opened. The record is optional: a failure to write it
    /// leaves the connection as it is. A preview's made-up connections are never recorded.
    #[cfg(feature = "owned-core")]
    fn remember_connection(&self, host: &str, cx: &mut Context<Self>) {
        #[cfg(debug_assertions)]
        if self.previewing {
            return;
        }
        if let Source::Owned { core, .. } = &self.source {
            let (core, host) = (core.clone(), host.to_owned());
            cx.background_executor()
                .spawn(async move {
                    let _ = core.record_connection(&host);
                })
                .detach();
        }
    }

    fn dock(&mut self, id: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.layout.dock(id);
        self.focus_tab(id, window, cx);
        cx.notify();
    }

    fn toggle_dock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self.layout.docked {
            self.layout.maximized = false;
            self.layout.dock_visible = !self.layout.dock_visible;
            let focus = if self.layout.dock_visible {
                id
            } else {
                self.layout.active
            };
            self.focus_tab(focus, window, cx);
            cx.notify();
        }
    }

    fn undock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.layout.undock();
        self.focus_tab(self.layout.active, window, cx);
        cx.notify();
    }

    fn close(&mut self, id: usize, window: &mut Window, cx: &mut Context<Self>) {
        if self.tab(id).is_none() {
            return;
        }
        // A remote tmux session can end while the user is typing in another tab.
        let previous_active = self.layout.active;
        let closed_terminal_focused = self.terminal_focused(id, window, cx);
        #[cfg(feature = "owned-core")]
        let owner = match self.tab(id).map(|tab| &tab.content) {
            Some(Content::ConsoleTable { owner, view }) => {
                view.update(cx, |console, cx| console.close_table(id, cx));
                (self.layout.active == id).then_some(*owner)
            }
            Some(Content::Console(_)) => {
                self.tabs.retain(|tab| {
                    if matches!(&tab.content, Content::ConsoleTable { owner, .. } if *owner == id) {
                        self.layout.close(tab.id);
                        false
                    } else {
                        true
                    }
                });
                None
            }
            _ => None,
        };
        self.tabs.retain(|tab| tab.id != id);
        self.layout.close(id);
        #[cfg(feature = "owned-core")]
        if let Some(owner) = owner {
            self.layout.select(owner);
        }
        #[cfg(feature = "owned-core")]
        if self.tabs.is_empty() && crate::settings::close_workspace_on_last_tab(cx) {
            cx.defer_in(window, |this, window, cx| {
                if !this.tabs.is_empty() || !this.pending_connections.is_empty() || this.confirming {
                    return;
                }
                if crate::system::background(window, cx) {
                    return;
                }
                // Create the replacement first. Losing the last window can stop the platform event loop.
                if crate::system::last_window(window, cx)
                    && crate::connections::new_default_launcher(window.display(cx).map(|d| d.id()), cx).is_none()
                {
                    this.notice = Some(tr("Could not open Connections. Workspace stayed open.").into());
                    cx.notify();
                    return;
                }
                window.remove_window();
            });
        }
        if self.layout.active != previous_active || closed_terminal_focused {
            self.focus_tab(self.layout.active, window, cx);
        }
        cx.notify();
    }

    fn request_close(&mut self, id: usize, window: &mut Window, cx: &mut Context<Self>) {
        if id == LIBRARY || self.confirming {
            return;
        }
        #[cfg(feature = "owned-core")]
        if self.tab(id).is_some_and(|tab| tab.content.busy(cx)) {
            return;
        }
        if self.confirm_disconnect(id, cx) {
            self.confirm(Some(id), window, cx);
        } else {
            self.close(id, window, cx);
        }
    }

    pub(super) fn request_window_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        #[cfg(feature = "owned-core")]
        if crate::system::background(window, cx) {
            return false;
        }

        #[cfg(feature = "owned-core")]
        if self.tabs.iter().any(|tab| tab.content.busy(cx)) {
            self.notice = Some(tr("Wait for the file transfer to finish before closing this window.").into());
            cx.notify();
            return false;
        }
        let sessions = self.sessions_to_end(cx);
        // Closing the last window quits Lunport, which also stops the tunnels and database ports that run.
        #[cfg(feature = "owned-core")]
        if crate::system::last_window(window, cx) {
            let (tunnels, databases) = crate::connections::running(cx);
            let ending = crate::quit::Ending {
                sessions,
                tunnels,
                databases,
                unsaved: false,
                installs_update: false,
            };
            if ending.stops_connections()
                && let Some(question) = ending.question(true)
            {
                crate::quit::ask(question, window, cx);
                return false;
            }
        }
        if sessions == 0 {
            return true;
        }
        if !self.confirming {
            self.confirm(None, window, cx);
        }
        false
    }

    /// How many sessions open here end when the window closes, and are asked about first.
    fn sessions_to_end(&self, cx: &App) -> usize {
        self.tabs.iter().filter(|tab| self.confirm_disconnect(tab.id, cx)).count()
    }

    /// How many sessions that are open here quitting would end. `None` while a file transfer runs, which quitting waits for,
    /// and while the window is already asking about a tab or its own closing.
    #[cfg(feature = "owned-core")]
    pub(crate) fn sessions_at_quit(&self, cx: &App) -> Option<usize> {
        if self.confirming || self.tabs.iter().any(|tab| tab.content.busy(cx)) {
            return None;
        }
        Some(self.sessions_to_end(cx))
    }

    /// Says that a running file transfer is what quitting waits for. A question that is open here speaks for itself.
    #[cfg(feature = "owned-core")]
    pub(crate) fn say_what_holds_quitting(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.confirming && self.tabs.iter().any(|tab| tab.content.busy(cx)) {
            crate::system::reveal(window, cx);
            self.notice = Some(tr("Wait for the file transfer to finish before quitting.").into());
            cx.notify();
        }
    }

    fn confirm(&mut self, id: Option<usize>, window: &mut Window, cx: &mut Context<Self>) {
        self.confirming = true;
        let tmux = |tab: &Tab| match &tab.content {
            Content::Tmux(view) => Some(view.read(cx).session_name().map(str::to_owned)),
            _ => None,
        };
        let (message, detail, answers): (String, Option<String>, [&str; 2]) = match id.and_then(|id| self.tab(id)) {
            Some(tab) if tmux(tab).is_some() => (
                match tmux(tab).flatten() {
                    Some(session) => message("Detach from {0}?", &[&session]),
                    None => tr("Detach from tmux?").into(),
                },
                Some(tr("The remote tmux configuration may end this session when its last client detaches.").into()),
                [tr("Cancel"), tr("Detach")],
            ),
            #[cfg(feature = "owned-core")]
            Some(Tab {
                content: Content::Console(_),
                ..
            }) => (
                tr("Close SQL console?").into(),
                Some(tr("The SQL in its editor and its results will be discarded. A statement that is still running stops.").into()),
                [tr("Cancel"), tr("Close console")],
            ),
            Some(_) => {
                // Asked only for a terminal whose session runs while the setting is on, which is when the question exists.
                let question = shell_end_question(ShellEnd::Close, true, true).expect("a running session is asked about");
                (question.title.into(), question.detail, question.answers)
            }
            None => {
                let terminals = self.tabs.iter().any(|tab| {
                    matches!(tab.content, Content::Shell(_) | Content::Tmux(_)) && self.confirm_disconnect(tab.id, cx)
                });
                let consoles = self.tabs.iter().any(|tab| {
                    !matches!(tab.content, Content::Shell(_) | Content::Tmux(_)) && self.confirm_disconnect(tab.id, cx)
                });
                let remote_may_end = self.tabs.iter().any(|t| {
                    matches!(&t.content, Content::Tmux(v) if !v.read(cx).ended() && v.read(cx).may_end_on_detach())
                });
                let Some(question) = window_close_question(terminals, consoles, remote_may_end) else {
                    self.confirming = false;
                    window.remove_window();
                    return;
                };
                (question.title.into(), question.detail, question.answers)
            }
        };
        let answer = window.prompt(PromptLevel::Warning, &message, detail.as_deref(), &answers, cx);
        cx.spawn_in(window, async move |view, cx| {
            let disconnect = answer.await.ok() == Some(1);
            let _ = view.update_in(cx, |this, window, cx| {
                this.confirming = false;
                if disconnect {
                    if let Some(id) = id {
                        this.close(id, window, cx);
                    } else {
                        window.remove_window();
                    }
                }
            });
        })
        .detach();
    }
}

/// What closing the window asks first, or `None` when nothing in it would be lost. `terminals` is whether it would end
/// terminal sessions, `consoles` whether SQL consoles hold SQL or run a statement, and `remote_may_end` whether a remote
/// tmux server ends its session with its last client.
fn window_close_question(terminals: bool, consoles: bool, remote_may_end: bool) -> Option<crate::quit::Question> {
    let (title, answers) = if terminals {
        (tr("Disconnect all terminals and close this window?"), [tr("Cancel"), tr("Disconnect")])
    } else if consoles {
        (tr("Close all SQL consoles and close this window?"), [tr("Cancel"), tr("Close")])
    } else {
        return None;
    };
    let detail: Vec<&str> = [
        (terminals && remote_may_end)
            .then_some(tr("The remote tmux server is configured to end the session when its last client detaches.")),
        consoles.then_some(tr("SQL in the console editors and their results will be discarded.")),
    ]
    .into_iter()
    .flatten()
    .collect();
    Some(crate::quit::Question {
        title,
        detail: (!detail.is_empty()).then(|| detail.join(" ")),
        answers,
    })
}

/// The tab of the console that is open on `database`, when there is one: the first in tab order whose session has not been
/// closed. Each console is given as its tab, its database and whether it is closed.
#[cfg(feature = "owned-core")]
fn open_console_of<'a>(consoles: impl IntoIterator<Item = (usize, &'a str, bool)>, database: &str) -> Option<usize> {
    consoles
        .into_iter()
        .find(|(_, open, closed)| !closed && *open == database)
        .map(|(tab, _, _)| tab)
}

/// A way the person ends a terminal's SSH session on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShellEnd {
    /// Closing its tab.
    Close,
    /// Ending the session and keeping the tab with its output.
    Disconnect,
    /// Ending the session to open a new shell in the same tab.
    Reconnect,
}

/// The question asked before a terminal's session is ended in this way, or `None` when it ends without one: the session is
/// already over (`live`), or "Confirm before closing a terminal" is off (`confirm`). The one setting answers for every way.
fn shell_end_question(way: ShellEnd, live: bool, confirm: bool) -> Option<crate::quit::Question> {
    if !live || !confirm {
        return None;
    }
    let (title, detail, answer) = match way {
        ShellEnd::Close => (
            tr("Close terminal?"),
            tr("This ends this SSH session. Running commands may stop. Reconnecting opens a new shell."),
            tr("Close terminal"),
        ),
        ShellEnd::Disconnect => (
            tr("Disconnect session?"),
            tr("This ends this SSH session. Running commands may stop. The tab keeps its output, and Reconnect opens a new shell."),
            tr("Disconnect"),
        ),
        ShellEnd::Reconnect => (
            tr("Reconnect terminal?"),
            tr("This ends the current SSH session and opens a new shell. Running commands may stop. Previous output stays in this tab."),
            tr("Reconnect"),
        ),
    };
    Some(crate::quit::Question {
        title,
        detail: Some(detail.into()),
        answers: [tr("Cancel"), answer],
    })
}

/// What the Workspace does with a host it is asked to connect to, from Connections or from Quick connect.
#[cfg(feature = "owned-core")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostOpening {
    /// Shows the tab of the shell that is still open on the host.
    Show(usize),
    /// Opens a new shell.
    Shell,
    /// Opens tmux on the host, which lists its sessions each time.
    Tmux,
}

/// What to do with the host: `tmux` is whether tmux was asked for, and each shell is given as its tab, its host and whether its
/// session ended.
#[cfg(feature = "owned-core")]
fn host_opening<'a>(tmux: bool, shells: impl IntoIterator<Item = (usize, &'a str, bool)>, host: &str) -> HostOpening {
    if tmux {
        return HostOpening::Tmux;
    }
    shells
        .into_iter()
        .find(|(_, open, ended)| !ended && *open == host)
        .map_or(HostOpening::Shell, |(tab, _, _)| HostOpening::Show(tab))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_setting_decides_whether_ending_a_running_session_asks() {
        for way in [ShellEnd::Close, ShellEnd::Disconnect, ShellEnd::Reconnect] {
            assert!(shell_end_question(way, true, true).is_some(), "{way:?} asks while the setting is on");
            assert_eq!(shell_end_question(way, true, false), None, "{way:?} does not ask while the setting is off");
            assert_eq!(shell_end_question(way, false, true), None, "{way:?} has nothing to end once the session is over");
        }
        let asked = |way| shell_end_question(way, true, true).unwrap();
        assert_eq!(asked(ShellEnd::Close).title, "Close terminal?");
        assert_eq!(asked(ShellEnd::Close).answers, ["Cancel", "Close terminal"]);
        assert_eq!(asked(ShellEnd::Disconnect).title, "Disconnect session?");
        assert_eq!(asked(ShellEnd::Disconnect).answers, ["Cancel", "Disconnect"]);
        assert_eq!(asked(ShellEnd::Reconnect).title, "Reconnect terminal?");
        assert_eq!(asked(ShellEnd::Reconnect).answers, ["Cancel", "Reconnect"]);
    }

    #[cfg(feature = "owned-core")]
    #[test]
    fn connecting_to_a_host_shows_the_shell_already_open_on_it() {
        let web = "host-web-1";
        assert_eq!(host_opening(false, [], web), HostOpening::Shell);
        assert_eq!(host_opening(false, [(2, "host-db-1", false)], web), HostOpening::Shell);
        assert_eq!(host_opening(false, [(2, "host-db-1", false), (5, web, false)], web), HostOpening::Show(5));
        // A shell whose session ended is not brought back; a new one opens instead.
        assert_eq!(host_opening(false, [(5, web, true)], web), HostOpening::Shell);
        assert_eq!(host_opening(false, [(5, web, true), (6, web, false)], web), HostOpening::Show(6));
        // tmux lists the host's sessions again, whatever is open.
        assert_eq!(host_opening(true, [(5, web, false)], web), HostOpening::Tmux);
    }

    #[cfg(feature = "owned-core")]
    #[test]
    fn opening_a_database_shows_the_console_already_open_on_it() {
        let orders = "database-orders";
        assert_eq!(open_console_of([], orders), None);
        assert_eq!(open_console_of([(4, "database-billing", false)], orders), None);
        assert_eq!(open_console_of([(4, "database-billing", false), (7, orders, false)], orders), Some(7));
        // The first of two consoles on the same database is the one the explorer and Quick connect show too.
        assert_eq!(open_console_of([(7, orders, false), (9, orders, false)], orders), Some(7));
        // A console whose session was closed is not brought back; a new one opens instead.
        assert_eq!(open_console_of([(7, orders, true)], orders), None);
        assert_eq!(open_console_of([(7, orders, true), (9, orders, false)], orders), Some(9));
    }

    #[test]
    fn closing_the_window_asks_about_terminals_as_it_always_did() {
        assert_eq!(window_close_question(false, false, false), None);
        let plain = window_close_question(true, false, false).expect("terminals are asked about");
        assert_eq!(plain.title, "Disconnect all terminals and close this window?");
        assert_eq!(plain.detail, None);
        assert_eq!(plain.answers, ["Cancel", "Disconnect"]);
        assert_eq!(
            window_close_question(true, false, true).and_then(|question| question.detail),
            Some("The remote tmux server is configured to end the session when its last client detaches.".into())
        );
    }

    #[test]
    fn closing_the_window_says_what_sql_consoles_would_lose() {
        let consoles = window_close_question(false, true, false).expect("a console that holds SQL is asked about");
        assert_eq!(consoles.title, "Close all SQL consoles and close this window?");
        assert_eq!(consoles.answers, ["Cancel", "Close"]);
        assert_eq!(
            consoles.detail.as_deref(),
            Some("SQL in the console editors and their results will be discarded.")
        );
        let all = window_close_question(true, true, true).expect("terminals are asked about");
        assert_eq!(all.title, "Disconnect all terminals and close this window?");
        assert_eq!(
            all.detail.as_deref(),
            Some(concat!(
                "The remote tmux server is configured to end the session when its last client detaches. ",
                "SQL in the console editors and their results will be discarded."
            ))
        );
    }

    #[test]
    fn stale_actions_and_database_routes_are_unavailable_during_and_after_a_failed_refresh() {
        let mut library = Library::Ready(backend::Catalog {
            hosts: vec![Host {
                id: "web-1".into(),
                name: "web-1".into(),
                address: "localhost".into(),
            }],
            databases: vec![databases::smoke_database()],
        });
        assert_eq!(library.hosts().len(), 1);
        assert_eq!(library.databases().len(), 1);
        for state in [Library::Loading, Library::Unavailable("unavailable".into())] {
            library = state;
            assert!(library.hosts().is_empty());
            assert!(library.databases().is_empty());
        }
    }
}
