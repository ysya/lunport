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
mod groups;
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
mod sync;

#[cfg(feature = "owned-core")]
use gpui::Focusable;
#[cfg(feature = "owned-core")]
pub(crate) use group_editor::GroupEditor;
#[cfg(feature = "owned-core")]
pub(crate) use records_editor::{Closed, Connect, CreatedConnection, Edit, RecordsEditor, Saved};
#[cfg(feature = "owned-core")]
pub(crate) use {
    database_editor::{
        DatabaseClosed, DatabaseEditor, DatabaseSaved, RouteHost, has_password, kind_label, shown,
        tls_description, tls_label,
    },
    database_ports::{Action as PortAction, PortsDocument},
    tunnels::create_tunnel,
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
    Database(String),
    #[cfg(feature = "owned-core")]
    Editor(Entity<records_editor::RecordsEditor>),
    #[cfg(feature = "owned-core")]
    Console(Entity<sql_console::SqlConsole>),
    #[cfg(feature = "owned-core")]
    ConsoleTable { owner: usize, view: Entity<sql_console::SqlConsole> },
    #[cfg(feature = "owned-core")]
    DatabaseEditor(Entity<database_editor::DatabaseEditor>),
    #[cfg(feature = "owned-core")]
    DatabasePorts(Entity<database_ports::PortsDocument>),
    #[cfg(feature = "owned-core")]
    Sync(Entity<sync::SyncDocument>),
    #[cfg(feature = "owned-core")]
    Tunnels(Entity<tunnels::TunnelDocument>),
    #[cfg(feature = "owned-core")]
    Cloud(Entity<cloud::CloudDocument>),
    #[cfg(feature = "owned-core")]
    Files(Entity<library_files::LibraryFiles>),
    #[cfg(feature = "owned-core")]
    HostFiles(Entity<host_files::HostFiles>),
}

#[cfg(feature = "owned-core")]
impl Content {
    fn busy(&self, cx: &App) -> bool {
        match self {
            Self::Sync(view) => view.read(cx).busy(),
            Self::Tunnels(view) => view.read(cx).saving(),
            Self::Cloud(view) => view.read(cx).busy(),
            Self::Files(view) => view.read(cx).busy,
            Self::HostFiles(view) => view.read(cx).transferring(),
            Self::Editor(view) => view.read(cx).saving(),
            Self::DatabaseEditor(view) => view.read(cx).saving(),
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
        #[cfg(feature = "owned-core")]
        if self.layout.active != id
            && let Some(Content::Sync(view)) = self.tab(self.layout.active).map(|t| &t.content)
        {
            view.update(cx, |view, cx| view.clear_secrets(cx));
        }
        self.layout.select(id);
        self.focus_tab(id, window, cx);
        cx.notify();
    }

    fn focus_tab(&self, id: usize, window: &mut Window, cx: &App) {
        match self.tab(id).map(|t| &t.content) {
            #[cfg(feature = "owned-core")]
            Some(Content::Sync(view)) => view.read(cx).focus_handle(cx).focus(window),
            #[cfg(feature = "owned-core")]
            Some(Content::Console(view)) => view.read(cx).focus_document(false, window, cx),
            #[cfg(feature = "owned-core")]
            Some(Content::ConsoleTable { view, .. }) => view.read(cx).focus_document(true, window, cx),
            #[cfg(feature = "owned-core")]
            Some(Content::Files(view)) => view.read(cx).focus.focus(window),
            #[cfg(feature = "owned-core")]
            Some(Content::Editor(view)) => view.read(cx).focus_handle(cx).focus(window),
            #[cfg(feature = "owned-core")]
            Some(Content::DatabaseEditor(view)) => view.focus_handle(cx).focus(window),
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
                !shell.ended && crate::settings::confirm_terminal_close(cx)
            }
            Some(Content::Tmux(view)) => {
                !view.read(cx).ended() && view.read(cx).may_end_on_detach()
            }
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

    fn open_database(&mut self, record_id: &str, window: &mut Window, cx: &mut Context<Self>) {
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
        self.notice = Some("Close a terminal before opening another (maximum 8).".into());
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
                    this.notice = Some(result.err().unwrap_or_else(|| "Opened the external terminal.".into()));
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
                        Event::Ended("Terminal transport closed.".into()),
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
            status: "Connecting…".into(),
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
                return;
            }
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
                            let port = port.upgrade().ok_or("Terminal closed")?;
                            let session = port.session.borrow();
                            let Some(ShellLink::Broker(session)) = session.as_ref() else {
                                return Err("Terminal closed".into());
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
                shell.status = "Connected".into();
                shell.recovery.opened(std::time::Instant::now());
            }
            Event::TmuxSessions(_) => {
                shell.status = "Unexpected tmux session list for an SSH shell.".into()
            }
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
            self.notice = Some("Wait for the library to finish saving.".into());
            cx.notify();
            return false;
        }
        if !self
            .tabs
            .iter()
            .any(|tab| self.confirm_disconnect(tab.id, cx))
        {
            return true;
        }
        if !self.confirming {
            self.confirm(None, window, cx);
        }
        false
    }

    #[cfg(feature = "owned-core")]
    pub(crate) fn quit_application(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.tabs.iter().any(|tab| tab.content.busy(cx)) {
            crate::system::reveal(window, cx);
            self.notice = Some("Wait for the library operation to finish before quitting.".into());
            cx.notify();
            return;
        }
        if !self
            .tabs
            .iter()
            .any(|tab| self.confirm_disconnect(tab.id, cx))
        {
            cx.quit();
            return;
        }
        if self.confirming {
            return;
        }
        crate::system::reveal(window, cx);
        self.confirming = true;
        let answer = window.prompt(
            PromptLevel::Warning,
            "Disconnect open sessions and quit Lunport?",
            None,
            &["Cancel", "Quit"],
            cx,
        );
        cx.spawn(async move |view, cx| {
            let quit = answer.await.ok() == Some(1);
            let _ = view.update(cx, |this, cx| {
                this.confirming = false;
                if quit {
                    cx.quit();
                } else {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn confirm(&mut self, id: Option<usize>, window: &mut Window, cx: &mut Context<Self>) {
        self.confirming = true;
        let tmux = |tab: &Tab| match &tab.content {
            Content::Tmux(view) => Some(view.read(cx).session_name().map(str::to_owned)),
            _ => None,
        };
        let (message, detail, agree) = match id.and_then(|id| self.tab(id)) {
            Some(tab) if tmux(tab).is_some() => (
                match tmux(tab).flatten() {
                    Some(session) => format!("Detach from {session}?"),
                    None => "Detach from tmux?".into(),
                },
                Some("The remote tmux configuration may end this session when its last client detaches."),
                "Detach",
            ),
            Some(_) => (
                "Close terminal?".into(),
                Some("This ends this SSH session. Running commands may stop. Reconnecting opens a new shell."),
                "Close terminal",
            ),
            None => {
                let remote_may_end = self.tabs.iter().any(|t| {
                    matches!(&t.content, Content::Tmux(v) if !v.read(cx).ended() && v.read(cx).may_end_on_detach())
                });
                (
                    "Disconnect all terminals and close this window?".into(),
                    remote_may_end.then_some(
                        "The remote tmux server is configured to end the session when its last client detaches.",
                    ),
                    "Disconnect",
                )
            }
        };
        let answer = window.prompt(PromptLevel::Warning, &message, detail, &["Cancel", agree], cx);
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

#[cfg(test)]
mod tests {
    use super::*;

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
