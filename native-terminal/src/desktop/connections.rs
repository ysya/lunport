//! Search the saved library and send a selection to the shared Workspace window.
use crate::{
    backend::{self, Catalog, Host},
    databases, settings,
    workspace::{Source, Workspace},
};
use gpui::{
    AnyWindowHandle, App, Bounds, Context, DisplayId, Entity, Global, KeyBinding, SharedString,
    TitlebarOptions, WeakEntity, Window, WindowBounds, WindowOptions, actions, div, prelude::*, px,
    rgb, size,
};
use gpui_component::{
    button::Button,
    input::{Input, InputEvent, InputState},
};

mod smoke;
pub(crate) use smoke::run as smoke;

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Open {
    Workspace,
    Host(String, bool),
    Database(String),
    EditHost(String),
    EditDatabase(String),
    NewHost,
    NewDatabase,
    Key(String),
    NewKey,
    Sync,
    Tunnels,
    DatabasePorts,
    Cloud,
}

struct Windows {
    source: Source,
    workspace: Option<(AnyWindowHandle, WeakEntity<Workspace>)>,
    connections: Option<(AnyWindowHandle, WeakEntity<Connections>)>,
}
impl Global for Windows {}

actions!(native_connections, [ShowConnections, CloseConnections]);

pub(crate) fn init(source: Source, cx: &mut App) {
    if let Source::Owned { core, .. } = &source {
        let core = core.clone();
        cx.on_app_quit(move |_| {
            core.stop_tunnels_on_quit();
            core.stop_database_ports_on_quit();
            std::future::ready(())
        })
        .detach();
    }
    cx.set_global(Windows {
        source,
        workspace: None,
        connections: None,
    });
    let shortcut = if cfg!(target_os = "macos") {
        "cmd-k"
    } else {
        "ctrl-shift-k"
    };
    let close = if cfg!(target_os = "macos") {
        "cmd-w"
    } else {
        "ctrl-w"
    };
    cx.bind_keys([
        KeyBinding::new(shortcut, ShowConnections, Some("Workspace")),
        KeyBinding::new(
            if cfg!(target_os = "macos") {
                "cmd-k"
            } else {
                "ctrl-k"
            },
            ShowConnections,
            Some("Connections"),
        ),
        KeyBinding::new(close, CloseConnections, Some("Connections")),
    ]);
    cx.on_action(|_: &ShowConnections, cx| open(None, cx));
    cx.on_window_closed(|cx| sync_focus(cx)).detach();
}

pub(crate) fn workspace_is_saving(cx: &App) -> bool {
    cx.try_global::<Windows>()
        .and_then(|windows| windows.workspace.as_ref())
        .and_then(|(_, view)| view.upgrade())
        .is_some_and(|workspace| workspace.read(cx).saving_other_documents(cx))
}

pub(crate) fn register_workspace(window: &Window, view: &Entity<Workspace>, cx: &mut App) {
    cx.global_mut::<Windows>().workspace = Some((window.window_handle(), view.downgrade()));
}

#[cfg(target_os = "linux")]
pub(crate) fn window_title(handle: AnyWindowHandle, cx: &App) -> Option<&'static str> {
    let windows = cx.global::<Windows>();
    if windows
        .connections
        .as_ref()
        .is_some_and(|(h, _)| *h == handle)
    {
        Some("Connections")
    } else if windows
        .workspace
        .as_ref()
        .is_some_and(|(h, _)| *h == handle)
    {
        Some("Workspace")
    } else {
        None
    }
}

pub(crate) fn sync_focus(cx: &mut App) {
    if !matches!(cx.global::<Windows>().source, Source::Owned { .. }) {
        return;
    }
    cx.defer(|cx| {
        let active = cx.windows().into_iter().any(|h| {
            h.update(cx, |_, window, _| window.is_window_active())
                .unwrap_or(false)
        });
        if let Source::Owned { core, .. } = &cx.global::<Windows>().source {
            core.set_focused(active);
        }
    });
}

fn active_display(cx: &mut App) -> Option<DisplayId> {
    cx.active_window().and_then(|handle| {
        handle
            .update(cx, |_, w, cx| w.display(cx).map(|d| d.id()))
            .ok()
            .flatten()
    })
}

pub(crate) fn open(display: Option<DisplayId>, cx: &mut App) {
    present(display, None, cx);
}

#[cfg(target_os = "linux")]
pub(crate) fn open_from_shortcut(token: Option<String>, cx: &mut App) {
    present(None, token, cx);
}

fn present(display: Option<DisplayId>, token: Option<String>, cx: &mut App) {
    cx.defer(move |cx| {
        if let Some((handle, view)) = cx.global::<Windows>().connections.clone() {
            #[cfg(target_os = "linux")]
            if token.is_none()
                && cx.compositor_name() == "Wayland"
                && crate::system::is_hidden(handle, cx)
                && restore_wayland_launcher(handle, cx)
            {
                return;
            }
            if handle
                .update(cx, |_, w, cx| {
                    view.update(cx, |v, cx| {
                        crate::system::reveal(w, cx);
                        v.search.update(cx, |input, cx| input.focus(w, cx));
                        #[cfg(target_os = "linux")]
                        if let Some(token) = token.as_ref() {
                            crate::system::activate_from_portal(token.clone(), w, cx);
                        }
                    })
                })
                .is_ok_and(|r| r.is_ok())
            {
                return;
            }
        }
        let display = display.or_else(|| active_display(cx));
        let bounds =
            WindowBounds::Windowed(Bounds::centered(display, size(px(920.), px(680.)), cx));
        if let Some(handle) = new_launcher(display, bounds, None, cx) {
            #[cfg(target_os = "linux")]
            if let Some(token) = token {
                let _ = handle.update(cx, |_, w, cx| {
                    crate::system::activate_from_portal(token, w, cx)
                });
            }
            #[cfg(not(target_os = "linux"))]
            let _ = (handle, token);
        } else {
            eprintln!("Could not open Connections.");
            let _ = show_workspace(Open::Workspace, display, cx);
        }
    });
}

fn new_launcher(
    display: Option<DisplayId>,
    bounds: WindowBounds,
    search: Option<SharedString>,
    cx: &mut App,
) -> Option<AnyWindowHandle> {
    cx.open_window(
        WindowOptions {
            display_id: display,
            window_bounds: Some(bounds),
            window_min_size: Some(size(px(640.), px(500.))),
            titlebar: Some(TitlebarOptions {
                title: Some("Connections".into()),
                ..Default::default()
            }),
            ..crate::window_options()
        },
        |window, cx| {
            window.set_window_title("Connections");
            settings::watch_window(window);
            window.on_window_should_close(cx, |window, cx| !crate::system::background(window, cx));
            let view = cx.new(|cx| Connections::new(window, cx));
            if let Some(search) = search {
                view.read(cx)
                    .search
                    .clone()
                    .update(cx, |input, cx| input.set_value(search, window, cx));
            }
            cx.global_mut::<Windows>().connections =
                Some((window.window_handle(), view.downgrade()));
            cx.new(|cx| gpui_component::Root::new(view, window, cx))
        },
    )
    .ok()
    .map(Into::into)
}

// A v1 Wayland shortcut may carry no activation token. Present a new launcher
// surface on explicit reopen, keeping its search and all Workspace sessions.
#[cfg(target_os = "linux")]
pub(crate) fn restore_wayland_launcher(handle: AnyWindowHandle, cx: &mut App) -> bool {
    let Some((current, view)) = cx.global::<Windows>().connections.clone() else {
        return false;
    };
    if current != handle {
        return false;
    }
    let Some(view) = view.upgrade() else {
        return false;
    };
    let search = view.read(cx).search.read(cx).value();
    let Ok((display, bounds)) = handle.update(cx, |_, w, cx| {
        (w.display(cx).map(|d| d.id()), w.window_bounds())
    }) else {
        return false;
    };
    if new_launcher(display, bounds, Some(search), cx).is_none() {
        return false;
    }
    crate::system::forget_hidden(handle, cx);
    let _ = handle.update(cx, |_, w, _| w.remove_window());
    true
}

#[cfg(all(target_os = "linux", debug_assertions))]
pub(crate) fn smoke_launcher(
    cx: &mut App,
    search: Option<&str>,
) -> Option<(AnyWindowHandle, SharedString)> {
    let (handle, view) = cx.global::<Windows>().connections.clone()?;
    let field = view.upgrade()?.read(cx).search.clone();
    if let Some(query) = search {
        handle
            .update(cx, |_, w, cx| {
                field.update(cx, |input, cx| input.set_value(query.to_owned(), w, cx))
            })
            .ok()?;
    }
    Some((handle, field.read(cx).value()))
}

pub(crate) fn open_tray_host(id: String, cx: &mut App) {
    let display = active_display(cx);
    if show_workspace(Open::Host(id, false), display, cx).is_err() {
        open(display, cx);
    }
}

pub(crate) fn request_quit(cx: &mut App) {
    if let Some((handle, view)) = cx.global::<Windows>().workspace.clone()
        && handle
            .update(cx, |_, w, cx| {
                view.update(cx, |this, cx| this.quit_application(w, cx))
            })
            .is_ok_and(|r| r.is_ok())
    {
        return;
    }
    cx.quit();
}

fn show_workspace(action: Open, display: Option<DisplayId>, cx: &mut App) -> Result<(), String> {
    let mut workspace = cx.global::<Windows>().workspace.clone();
    if !workspace
        .as_ref()
        .is_some_and(|(h, v)| cx.windows().contains(h) && v.upgrade().is_some())
    {
        crate::open_workspace(cx.global::<Windows>().source.clone(), display, false, cx)?;
        workspace = cx.global::<Windows>().workspace.clone();
    }
    let (window, view) = workspace.ok_or("Could not open Workspace.")?;
    window
        .update(cx, |_, window, cx| {
            crate::system::reveal(window, cx);
            view.update(cx, |workspace, cx| {
                workspace.from_connections(action, window, cx)
            })
        })
        .and_then(|r| r)
        .map_err(|_| "Could not open Workspace.".to_string())
}

struct Entries {
    catalog: Catalog,
    keys: Vec<(String, String)>,
    tags: Vec<(String, Vec<String>)>,
    editable: bool,
}
impl Entries {
    fn load(source: &Source) -> Result<Self, String> {
        match source {
            Source::Owned { core, .. } => {
                let snapshot = core.snapshot()?;
                Ok(Self {
                    catalog: crate::workspace::owned::catalog(&snapshot),
                    tags: snapshot
                        .hosts
                        .iter()
                        .filter(|host| !host.details.tags.is_empty())
                        .map(|host| (host.id.clone(), host.details.tags.clone()))
                        .collect(),
                    editable: !snapshot.account_locked,
                    keys: snapshot.keys.into_iter().map(|k| (k.id, k.name)).collect(),
                })
            }
            Source::Backend(path) => Ok(Self {
                catalog: backend::catalog(path)?,
                keys: Vec::new(),
                tags: Vec::new(),
                editable: false,
            }),
            Source::Smoke => Ok(Self {
                catalog: Catalog {
                    hosts: vec![Host {
                        id: "web-1".into(),
                        name: "web-1".into(),
                        address: "localhost".into(),
                    }],
                    databases: vec![databases::smoke_database()],
                },
                keys: Vec::new(),
                tags: Vec::new(),
                editable: false,
            }),
        }
    }

    fn tags(&self, host_id: &str) -> &[String] {
        self.tags
            .iter()
            .find(|(id, _)| id == host_id)
            .map_or(&[], |(_, tags)| tags)
    }

    /// A host is found by its name, address or tags.
    fn host_matches(&self, query: &str, host: &Host) -> bool {
        matches_text(
            query,
            &[&host.name, &host.address, &self.tags(&host.id).join(" ")],
        )
    }
}

struct Connections {
    search: Entity<InputState>,
    entries: Option<Entries>,
    loading: bool,
    pending_refresh: bool,
    error: Option<String>,
}

impl Connections {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Search hosts, databases and SSH keys")
        });
        search.update(cx, |input, cx| input.focus(window, cx));
        cx.subscribe_in(&search, window, |view, _, event, w, cx| match event {
            InputEvent::Change => cx.notify(),
            InputEvent::PressEnter { .. } => {
                if let Some(action) = view.first(cx) {
                    view.launch(action, w, cx);
                }
            }
            _ => {}
        })
        .detach();
        if let Source::Owned { core, .. } = &cx.global::<Windows>().source {
            let mut changes = core.library_changes();
            cx.spawn(async move |view, cx| {
                while changes.changed().await.is_ok() {
                    if view.update(cx, |view, cx| view.refresh(cx)).is_err() {
                        break;
                    }
                }
            })
            .detach();
        }
        cx.observe_window_activation(window, |view, w, cx| {
            sync_focus(cx);
            if w.is_window_active() {
                view.refresh(cx);
            }
        })
        .detach();
        sync_focus(cx);
        let mut view = Self {
            search,
            entries: None,
            loading: false,
            pending_refresh: false,
            error: None,
        };
        view.refresh(cx);
        view
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        if self.loading {
            self.pending_refresh = true;
            return;
        }
        let source = cx.global::<Windows>().source.clone();
        self.loading = true;
        self.entries = None;
        self.error = None;
        let read = cx
            .background_executor()
            .spawn(async move { Entries::load(&source) });
        cx.spawn(async move |view, cx| {
            let result = read.await;
            let _ = view.update(cx, |view, cx| {
                view.loading = false;
                if std::mem::take(&mut view.pending_refresh) {
                    view.refresh(cx);
                    return;
                }
                match result {
                    Ok(entries) => view.entries = Some(entries),
                    Err(error) => view.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn launch(&self, action: Open, window: &Window, cx: &mut Context<Self>) {
        let display = window.display(cx).map(|d| d.id());
        let view = cx.weak_entity();
        cx.defer(move |cx| {
            if let Err(error) = show_workspace(action, display, cx) {
                let _ = view.update(cx, |this, cx| {
                    this.error = Some(error);
                    cx.notify();
                });
            }
        });
    }

    fn query(&self, cx: &App) -> String {
        self.search.read(cx).value().trim().to_lowercase()
    }

    fn first(&self, cx: &App) -> Option<Open> {
        let rows = self.entries.as_ref()?;
        let q = self.query(cx);
        if let Some(host) = rows.catalog.hosts.iter().find(|h| rows.host_matches(&q, h)) {
            return Some(Open::Host(host.id.clone(), false));
        }
        if let Some(db) = rows
            .catalog
            .databases
            .iter()
            .find(|d| matches_text(&q, &[&d.name, &d.kind, &d.target, &d.route]))
        {
            return Some(Open::Database(db.id.clone()));
        }
        rows.keys
            .iter()
            .find(|(_, name)| rows.editable && matches_text(&q, &[name]))
            .map(|(id, _)| Open::Key(id.clone()))
    }

    fn action(
        &self,
        id: impl Into<gpui::ElementId>,
        label: &'static str,
        action: Open,
        cx: &mut Context<Self>,
    ) -> Button {
        Button::new(id)
            .label(label)
            .on_click(cx.listener(move |this, _, w, cx| this.launch(action.clone(), w, cx)))
    }
}

fn matches_text(query: &str, fields: &[&str]) -> bool {
    query
        .split_whitespace()
        .all(|word| fields.iter().any(|f| f.to_lowercase().contains(word)))
}

impl Render for Connections {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = settings::palette(cx);
        let owned = matches!(cx.global::<Windows>().source, Source::Owned { .. });
        let q = self.query(cx);
        let mut bar = div()
            .flex()
            .flex_wrap()
            .gap_2()
            .child(self.action("workspace", "Workspace", Open::Workspace, cx))
            .child(
                Button::new("refresh")
                    .label("Refresh")
                    .on_click(cx.listener(|view, _, _, cx| view.refresh(cx))),
            )
            .child(
                Button::new("settings")
                    .label("Settings")
                    .on_click(|_, _, cx| settings::open(cx)),
            );
        if owned {
            bar = bar
                .child(self.action("tunnels", "SSH tunnels", Open::Tunnels, cx))
                .child(self.action("database-ports", "Cloud SQL ports", Open::DatabasePorts, cx))
                .child(self.action("cloud", "Google Cloud", Open::Cloud, cx))
                .child(self.action("sync", "Sync", Open::Sync, cx));
        }
        let mut list = div()
            .id("connections-list")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_2();
        if let Some(entries) = &self.entries {
            let mut count = 0;
            let heading = |label: &'static str| {
                div()
                    .pt_3()
                    .text_sm()
                    .text_color(rgb(colors.muted))
                    .child(label)
            };
            let row = |name: &str, detail: &str, tags: Option<gpui::Div>| {
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .border_b_1()
                    .border_color(rgb(colors.border))
                    .pb_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(div().truncate().child(name.to_owned()))
                            .when(!detail.is_empty(), |r| {
                                r.child(
                                    div()
                                        .text_sm()
                                        .truncate()
                                        .text_color(rgb(colors.muted))
                                        .child(detail.to_owned()),
                                )
                            })
                            .children(tags),
                    )
            };
            let hosts = entries
                .catalog
                .hosts
                .iter()
                .filter(|h| entries.host_matches(&q, h));
            for (index, host) in hosts.enumerate() {
                if index == 0 {
                    list = list.child(heading("SSH hosts"));
                }
                count += 1;
                let tags = crate::workspace::owned::tag_row(entries.tags(&host.id), cx);
                let mut line = row(&host.name, &host.address, tags)
                    .child(self.action(
                        SharedString::from(format!("ssh-{}", host.id)),
                        "SSH",
                        Open::Host(host.id.clone(), false),
                        cx,
                    ))
                    .child(self.action(
                        SharedString::from(format!("tmux-{}", host.id)),
                        "tmux",
                        Open::Host(host.id.clone(), true),
                        cx,
                    ));
                if entries.editable {
                    line = line.child(self.action(
                        SharedString::from(format!("edit-host-{}", host.id)),
                        "Edit",
                        Open::EditHost(host.id.clone()),
                        cx,
                    ));
                }
                list = list.child(line);
            }
            for (index, db) in entries
                .catalog
                .databases
                .iter()
                .filter(|d| matches_text(&q, &[&d.name, &d.kind, &d.target, &d.route]))
                .enumerate()
            {
                if index == 0 {
                    list = list.child(heading("Databases"));
                }
                count += 1;
                let mut line = row(
                    &db.name,
                    &format!("{} · {} · {}", db.kind, db.target, db.route),
                    None,
                )
                .child(self.action(
                    SharedString::from(format!("open-db-{}", db.id)),
                    "Open",
                    Open::Database(db.id.clone()),
                    cx,
                ));
                if entries.editable {
                    line = line.child(self.action(
                        SharedString::from(format!("edit-db-{}", db.id)),
                        "Edit",
                        Open::EditDatabase(db.id.clone()),
                        cx,
                    ));
                }
                list = list.child(line);
            }
            for (index, (id, name)) in entries
                .keys
                .iter()
                .filter(|(_, n)| matches_text(&q, &[n]))
                .enumerate()
            {
                if index == 0 {
                    list = list.child(heading("SSH keys"));
                }
                count += 1;
                let mut line = row(name, "", None);
                if entries.editable {
                    line = line.child(self.action(
                        SharedString::from(format!("key-{id}")),
                        "Edit",
                        Open::Key(id.clone()),
                        cx,
                    ));
                }
                list = list.child(line);
            }
            if count == 0 {
                list = list.child(if q.is_empty() {
                    "No saved connections."
                } else {
                    "No matches."
                });
            }
            if entries.editable {
                bar = bar
                    .child(self.action("new-host", "Add host", Open::NewHost, cx))
                    .child(self.action("new-database", "Add database", Open::NewDatabase, cx))
                    .child(self.action("new-key", "Generate key", Open::NewKey, cx));
            }
        }
        if self.loading {
            list = list.child("Loading connections…");
        }
        if let Some(error) = &self.error {
            list = list.child(div().text_color(rgb(colors.error)).child(error.clone()));
        }
        div()
            .key_context("Connections")
            .on_action(cx.listener(|_, _: &CloseConnections, w, cx| {
                if !crate::system::background(w, cx) {
                    w.remove_window();
                }
            }))
            .size_full()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .bg(rgb(colors.background))
            .text_color(rgb(colors.text))
            .child(div().text_lg().child("Connections"))
            .child(Input::new(&self.search))
            .child(bar)
            .child(list)
    }
}
