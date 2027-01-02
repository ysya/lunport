//! The library window: browse and search what is saved, edit a host or a key in the drawer over its right edge, and send
//! everything else to the shared Workspace window.
use crate::i18n::{message, tr};
#[cfg(feature = "owned-core")]
use lunport_service::desktop_core::cloud::GoogleIdentity;
use crate::{
    backend::{self, Catalog, Host},
    databases,
    quit::{self, Ending, Question},
    settings,
    workspace::{
        QuickConnect, SsmDraft,
        Closed, Connect, Created, CreatedConnection, Edit, GroupEditor, RecordsEditor, Saved, Source, Workspace,
        pages::{self, LibraryPage},
    },
};
use gpui::{
    AnyWindowHandle, App, Bounds, Context, DisplayId, Entity, Focusable, Global, KeyBinding, SharedString,
    TitlebarOptions, WeakEntity, Window, WindowBounds, WindowOptions, actions, div, prelude::*, px,
    size,
};
use gpui_component::input::{Input, InputEvent, InputState};

mod aws;
#[cfg(debug_assertions)]
pub(crate) use aws::preview_rds;
mod hosts;
mod keys;
// Named apart from the `databases` module of the catalog, which this file uses.
#[path = "connections/databases.rs"]
mod database_page;
pub(crate) use database_page::environment_badge;
mod render;
mod smoke;
pub(crate) use smoke::run as smoke;

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Open {
    Workspace,
    /// Quick connect, over the Workspace window.
    QuickConnect,
    /// The Keys page of the library window.
    Keys,
    Host(String, bool),
    /// A new host has been committed. Read the current library before opening it.
    ConnectCreatedHost(String),
    /// The pending connection after a new host requested a fresh library read.
    ConnectReadyHost(String),
    Database(String),
    EditHost(String),
    /// A new host that starts from the settings of the saved host with this id.
    DuplicateHost(String),
    EditDatabase(String),
    NewHost,
    NewHostInGroup(String),
    NewDatabase,
    NewRds(Box<crate::workspace::RdsDraft>),
    EditRds(String, Box<crate::workspace::RdsDraft>),
    OpenRdsConsole(String),
    BrowseRds,
    /// The EC2 tab of the AWS page.
    BrowseEc2,
    Key(String),
    NewKey,
    HostFiles(String),
    /// A new Group, inside the Group with this id or at the top level.
    NewGroup(Option<String>),
    EditGroup(String),
    /// Importing and exporting hosts and Groups.
    LibraryFiles,
    /// Exporting the library's hosts and Groups straight to a file.
    ExportLibrary,
    /// The dialog of saved workspaces and exports.
    SavedWorkspaces,
    Sync,
    Tunnels,
    /// The record of what AI clients did.
    Activity,
    Cloud,
    /// A new host that begins on Google Cloud IAP.
    NewIapHost,
    Aws,
    NewSsmHost(SsmDraft),
}

struct Windows {
    source: Source,
    workspace: Option<(AnyWindowHandle, WeakEntity<Workspace>)>,
    connections: Option<(AnyWindowHandle, WeakEntity<Connections>)>,
}
impl Global for Windows {}

actions!(
    native_connections,
    [ShowConnections, ShowWorkspace, CloseConnections, ReloadLibrary, DismissEditor, SaveEditor]
);

pub(crate) const SAVE_TOOLTIP: &str = if cfg!(target_os = "macos") { "Save (⌘S)" } else { "Save (Ctrl+S)" };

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
    let close = if cfg!(target_os = "macos") {
        "cmd-w"
    } else {
        "ctrl-w"
    };
    let (quick, workspace_quick) = if cfg!(target_os = "macos") {
        ("cmd-k", "cmd-k")
    } else {
        cx.bind_keys([KeyBinding::new("ctrl-k", QuickConnect, Some("WorkspaceWithoutSession"))]);
        ("ctrl-k", "ctrl-shift-k")
    };
    cx.bind_keys([
        KeyBinding::new(quick, QuickConnect, Some("Connections")),
        KeyBinding::new(workspace_quick, QuickConnect, Some("Workspace")),
        // The page's search also answers the web interface's shortcut for it.
        KeyBinding::new(
            if cfg!(target_os = "macos") {
                "cmd-f"
            } else {
                "ctrl-f"
            },
            ShowConnections,
            Some("Connections"),
        ),
        KeyBinding::new(close, CloseConnections, Some("Connections")),
        KeyBinding::new("escape", DismissEditor, Some("Connections")),
        KeyBinding::new(if cfg!(target_os = "macos") { "cmd-s" } else { "ctrl-s" }, SaveEditor, Some("LibraryEditor")),
    ]);
    cx.on_action(|_: &ShowConnections, cx| open(None, cx));
    cx.on_action(|_: &ShowWorkspace, cx| {
        // A menu action can arrive while the target window is dispatching it.
        cx.defer(|cx| {
            let display = active_display(cx);
            if let Err(error) = show_workspace(Open::Workspace, display, cx) {
                eprintln!("{error}");
            }
        });
    });
    cx.on_action(|_: &QuickConnect, cx| quick_connect(None, cx));
    cx.on_window_closed(|cx| sync_focus(cx)).detach();
}

pub(crate) fn workspace_is_saving(cx: &App) -> bool {
    let Some(windows) = cx.try_global::<Windows>() else {
        return false;
    };
    let workspace = windows
        .workspace
        .as_ref()
        .and_then(|(_, view)| view.upgrade())
        .is_some_and(|workspace| workspace.read(cx).saving_other_documents(cx));
    // A page of the library window can be in the middle of a change too.
    let library = windows
        .connections
        .as_ref()
        .and_then(|(_, view)| view.upgrade())
        .is_some_and(|view| view.read(cx).saving(cx));
    workspace || library
}

pub(crate) fn register_workspace(window: &Window, view: &Entity<Workspace>, cx: &mut App) {
    cx.global_mut::<Windows>().workspace = Some((window.window_handle(), view.downgrade()));
}

pub(crate) fn window_title(handle: AnyWindowHandle, cx: &App) -> Option<&'static str> {
    let windows = cx.try_global::<Windows>()?;
    if windows
        .connections
        .as_ref()
        .is_some_and(|(h, _)| *h == handle)
    {
        Some(tr("Connections"))
    } else if windows
        .workspace
        .as_ref()
        .is_some_and(|(h, _)| *h == handle)
    {
        Some(tr("Workspace"))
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

/// Shows the library window and opens `action` in it once the library has been read.
pub(crate) fn open_in_library(action: Open, cx: &mut App) {
    open(None, cx);
    when_read(move |view, window, cx| view.launch(action.clone(), window, cx), cx);
}

/// Reads the library again in the library window, when one is open: something outside the library changed what its cards say,
/// such as the AI access of a host.
pub(crate) fn reread(cx: &mut App) {
    let view = cx.try_global::<Windows>().and_then(|windows| windows.connections.as_ref()?.1.upgrade());
    if let Some(view) = view {
        view.update(cx, |view, cx| view.refresh(cx));
    }
}

/// Shows the library window on its Hosts page, every host listed, with the host `id` chosen and its details open.
pub(crate) fn show_host_in_library(id: String, cx: &mut App) {
    open(None, cx);
    when_read(
        move |view, window, cx| {
            view.show(Page::Hosts, window, cx);
            view.scope = Scope::All;
            view.selected = Some(id.clone());
            view.inspected = Some(id.clone());
            cx.notify();
        },
        cx,
    );
}

/// Opens the host editor in the library window on the host with this id, scrolled to where its route is chosen: what an AWS
/// instance's host still needs is there.
pub(crate) fn edit_host_route_in_library(id: String, cx: &mut App) {
    open(None, cx);
    when_read(
        move |view, window, cx| {
            view.launch(Open::EditHost(id.clone()), window, cx);
            if let Some(drawer) = &view.drawer {
                drawer.editor.read(cx).show_route();
            }
        },
        cx,
    );
}

/// Opens the host editor in the library window, as the Google Cloud page's hosts do: on the host with this id, or on a new host
/// that begins on Google Cloud IAP.
pub(crate) fn edit_host_in_library(id: Option<String>, cx: &mut App) {
    open(None, cx);
    when_read(
        move |view, window, cx| {
            let action = id.clone().map_or(Open::NewIapHost, Open::EditHost);
            view.launch(action, window, cx);
        },
        cx,
    );
}

/// Runs `then` on the library window once it has read the library, waiting up to ten seconds.
fn when_read(then: impl Fn(&mut Connections, &mut Window, &mut Context<Connections>) + 'static, cx: &mut App) {
    cx.spawn(async move |cx| {
        for _ in 0..400 {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(25))
                .await;
            let done = cx.update(|cx| {
                let Some((handle, view)) = cx.global::<Windows>().connections.clone() else {
                    return false;
                };
                let Some(view) = view.upgrade() else {
                    return false;
                };
                if view.read(cx).entries.is_none() {
                    return false;
                }
                let _ = handle.update(cx, |_, window, cx| view.update(cx, |view, cx| then(view, window, cx)));
                true
            });
            if done.unwrap_or(true) {
                break;
            }
        }
    })
    .detach();
}

#[cfg(target_os = "linux")]
pub(crate) fn open_from_shortcut(token: Option<String>, cx: &mut App) {
    if let Err(error) = show_workspace(Open::QuickConnect, active_display(cx), cx) {
        eprintln!("{error}");
        present(None, token, cx);
        return;
    }
    if let Some(token) = token
        && let Some(handle) = cx.global::<Windows>().workspace.as_ref().map(|(handle, _)| *handle)
    {
        let _ = handle.update(cx, |_, window, cx| crate::system::activate_from_portal(token, window, cx));
    }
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
                        if v.compact_browse_open {
                            v.close_browse(w, cx);
                        } else {
                            v.search.update(cx, |input, cx| input.focus(w, cx));
                        }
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
        if let Some(handle) = new_default_launcher(display, cx) {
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

pub(crate) fn new_default_launcher(display: Option<DisplayId>, cx: &mut App) -> Option<AnyWindowHandle> {
    let bounds = WindowBounds::Windowed(Bounds::centered(display, size(px(1100.), px(720.)), cx));
    new_launcher(display, bounds, None, cx)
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
            window_min_size: Some(size(px(800.), px(560.))),
            // The top bar takes the title bar's place on macOS, under the window's own buttons.
            titlebar: Some(TitlebarOptions {
                title: Some(tr("Connections").into()),
                appears_transparent: cfg!(target_os = "macos"),
                traffic_light_position: cfg!(target_os = "macos")
                    .then(|| gpui::point(px(14.), px(14.))),
            }),
            ..crate::window_options()
        },
        |window, cx| {
            window.set_window_title(tr("Connections"));
            settings::watch_window(window);
            let view = cx.new(|cx| Connections::new(window, cx));
            let closing = view.downgrade();
            window.on_window_should_close(cx, move |window, cx| {
                !crate::system::background(window, cx)
                    && closing
                        .update(cx, |view, cx| view.may_close(window, cx))
                        .unwrap_or(true)
            });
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

#[cfg(debug_assertions)]
pub(crate) fn smoke_quick_connect(cx: &App) -> Option<AnyWindowHandle> {
    let (handle, view) = cx.global::<Windows>().workspace.as_ref()?;
    (cx.windows().contains(handle) && view.upgrade()?.read(cx).smoke_palette_open()).then_some(*handle)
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

/// Opens one of the Workspace's documents on the preview library, by its name.
#[cfg(debug_assertions)]
pub(crate) fn preview(document: &str, cx: &mut App) {
    // The preview library's second host: in a Group, with a jump host, tags and notes.
    const HOST: &str = "00000000000000a2";
    // The Group that host is in.
    const GROUP: &str = "00000000000000b1";
    // A page or a selection of Connections itself.
    let library = |change: fn(&mut Connections)| {
        move |cx: &mut App| {
            if let Some(view) = cx
                .global::<Windows>()
                .connections
                .as_ref()
                .and_then(|(_, view)| view.upgrade())
            {
                view.update(cx, |view, cx| {
                    change(view);
                    cx.notify();
                });
            }
        }
    };
    // A page the library window makes when it is first shown, in the state the document names.
    let state = document.to_owned();
    let shown = move |action: Open, cx: &mut App| {
        cx.defer(move |cx| {
            let Some((handle, view)) = cx.global::<Windows>().connections.clone() else {
                return;
            };
            let _ = handle.update(cx, |_, window, cx| {
                view.update(cx, |view, cx| {
                    let transfer = matches!(action, Open::SavedWorkspaces);
                    view.launch(action, window, cx);
                    let page = if transfer {
                        view.transfer.as_ref().map(|transfer| &transfer.page)
                    } else {
                        view.pages.get(&view.page)
                    };
                    if let Some(page) = page {
                        pages::preview(page, &state, window, cx);
                    }
                })
            });
        })
    };
    if database_page::preview(document, cx) {
        return;
    }
    match document {
        "ai-migration-toast" => return crate::identity::mcp_notice::preview(cx),
        "details" => {
            return cx.defer(library(|view| {
                view.selected = Some(HOST.into());
                view.inspected = Some(HOST.into());
            }))
        }
        "details-iap" | "hosts-iap" => {
            let inspect = document == "details-iap";
            return when_read(
                move |view, _, cx| {
                    use lunport_service::desktop_core::cloud::{HostTransport, TransportKind};
                    if let Some(entries) = &mut view.entries
                        && let Some(snapshot) = &mut entries.snapshot
                        && let Some(host) = snapshot.hosts.iter_mut().find(|host| host.id == HOST)
                    {
                        host.route = Some(HostTransport {
                            host_id: HOST.into(),
                            kind: TransportKind::GcpIap {
                                project: "acme-dev-654321".into(),
                                zone: "asia-east1-b".into(),
                                instance: "web-1".into(),
                                interface: "nic0".into(),
                                profile: None,
                                account: Some("frank@example.com".into()),
                                os_login: true,
                                pam: None,
                            },
                        });
                        if let Some(card) = entries.hosts.iter_mut().find(|card| card.id == HOST) {
                            card.cloud = Some(CloudRoute::Iap(GoogleIdentity::new(None, Some("frank@example.com"))));
                        }
                        if inspect {
                            view.selected = Some(HOST.into());
                            view.inspected = Some(HOST.into());
                        }
                        cx.notify();
                    }
                },
                cx,
            );
        }
        // A host's AI access in each state its details and its card say.
        name if name.starts_with("details-ai") || name.starts_with("hosts-ai") => {
            let state = name.to_owned();
            return when_read(move |view, _, cx| view.preview_ai(&state, HOST, GROUP, cx), cx);
        }
        // A host reached through AWS Session Manager, with the AWS profile this computer uses for it or with none chosen yet.
        "details-ssm" | "details-ssm-unbound" => {
            let bound = document == "details-ssm";
            return when_read(
                move |view, _, cx| {
                    use lunport_service::desktop_core::cloud::{HostTransport, TransportKind};
                    let kind = TransportKind::AwsSsm {
                        account_id: "123456789012".into(),
                        region: "us-east-1".into(),
                        instance: "i-0123456789abcdef0".into(),
                    };
                    if let Some(entries) = &mut view.entries
                        && let Some(snapshot) = &mut entries.snapshot
                        && let Some(host) = snapshot.hosts.iter_mut().find(|host| host.id == HOST)
                    {
                        host.route = Some(HostTransport { host_id: HOST.into(), kind: kind.clone() });
                        if let Some(card) = entries.hosts.iter_mut().find(|card| card.id == HOST) {
                            card.cloud = Some(CloudRoute::from_kind(&kind, bound.then(|| "default".into())));
                        }
                        view.selected = Some(HOST.into());
                        view.inspected = Some(HOST.into());
                        cx.notify();
                    }
                },
                cx,
            );
        }
        "hosts-move" => return when_read(|view, window, cx| {
            view.open_organize(vec![HOST.into()], hosts::Kind::Move, window, cx);
        }, cx),
        "hosts-group" => return cx.defer(library(|view| view.scope = Scope::Group(GROUP.into()))),
        "hosts-selecting" => {
            return cx.defer(library(|view| {
                view.selecting = true;
                view.checked.insert(HOST.into());
            }))
        }
        "hosts-attention" => return cx.defer(library(|view| view.scope = Scope::NeedsAttention)),
        // A host whose jump host has been deleted, made up in memory once the library is read.
        "hosts-attention-route" => {
            return when_read(
                |view, _, cx| {
                    view.scope = Scope::NeedsAttention;
                    if let Some(host) = view.entries.as_mut().and_then(|entries| entries.hosts.first_mut()) {
                        (host.ready, host.readiness) = (false, "Needs review");
                        host.problem = Some(format!(
                            "The jump host of “{0}” is not in the library: it was deleted, or never saved here. Edit “{0}” and choose another jump host, or remove it.",
                            host.name
                        ));
                        view.selected = Some(host.id.clone());
                        view.inspected = Some(host.id.clone());
                    }
                    cx.notify();
                },
                cx,
            );
        }
        // Recent, with connections made up in memory once the library is read: a preview records none.
        "hosts-recent" | "hosts-recent-empty" => {
            let made_up = document == "hosts-recent";
            return when_read(
                move |view, _, cx| {
                    view.scope = Scope::Recent;
                    if let Some(entries) = view.entries.as_mut().filter(|_| made_up) {
                        for (host, at) in entries.hosts.iter_mut().zip([2_000, 1_000]) {
                            host.recent = Some(at);
                        }
                    }
                    cx.notify();
                },
                cx,
            );
        }
        // The page reads its own state from the rest of the name.
        activity if activity.starts_with("activity") => return shown(Open::Activity, cx),
        "collapsed" => return cx.defer(library(|view| view.navigation_collapsed = true)),
        _ => {}
    }
    // The other windows show their own states, and so do the pages that are views of their own, each by the start of the name.
    if let Some(state) = document.strip_prefix("settings") {
        return settings::preview(state.trim_start_matches('-'), cx);
    }
    if let Some(state) = document.strip_prefix("ask-") {
        // Started to check what comes to the front, the question opens once another application could be brought forward.
        if let Some(delay) = crate::system::question::preview_delay() {
            let state = state.to_owned();
            return cx
                .spawn(async move |cx| {
                    cx.background_executor().timer(delay).await;
                    let _ = cx.update(|cx| crate::approval::preview(&state, cx));
                })
                .detach();
        }
        return crate::approval::preview(state, cx);
    }
    if document.starts_with("key") {
        return keys::preview(document, cx);
    }
    if document.contains("tunnel") {
        return shown(Open::Tunnels, cx);
    }
    if document.starts_with("aws") {
        return shown(Open::Aws, cx);
    }
    if document.starts_with("cloud") {
        return shown(Open::Cloud, cx);
    }
    if document.starts_with("sync") {
        return shown(Open::Sync, cx);
    }
    if document.starts_with("import-transfer") {
        return shown(Open::SavedWorkspaces, cx);
    }
    if document.starts_with("import") {
        return shown(Open::LibraryFiles, cx);
    }
    // An editor opens in the drawer once the library has been read.
    let editor = match document {
        "host" | "host-end" | "host-iap" | "host-iap-options" | "host-iap-changed" => Some(Open::EditHost(HOST.into())),
        "host-duplicate" => Some(Open::DuplicateHost(HOST.into())),
        "new-host" => Some(Open::NewHost),
        "new-ssm-host" => Some(Open::NewSsmHost(aws::preview_draft())),
        // An instance with no profile chosen and no account yet: with profiles to choose from, and on a computer that has none.
        "new-ssm-host-unchosen" | "new-ssm-host-no-profiles" => Some(Open::NewSsmHost(SsmDraft {
            profile: String::new(),
            account_id: String::new(),
            ..aws::preview_draft()
        })),
        "new-iap-host" => Some(Open::NewIapHost),
        "new-key" => Some(Open::NewKey),
        "group" => Some(Open::EditGroup(GROUP.into())),
        "new-group" => Some(Open::NewGroup(None)),
        _ => None,
    };
    if let Some(action) = editor {
        let end = document.ends_with("-end");
        let route = document.starts_with("new-ssm-host-");
        when_read(
            move |view, window, cx| {
                view.launch(action.clone(), window, cx);
                if let Some(drawer) = &view.drawer {
                    let editor = drawer.editor.read(cx);
                    if end {
                        editor.show_end();
                    } else if route {
                        editor.show_route();
                    }
                }
            },
            cx,
        );
        return;
    }
    let action = match document {
        name if name.starts_with("workspace") => Open::Workspace,
        _ => {
            eprintln!("Preview documents: ai-migration-toast, details, details-iap, details-ssm, details-ssm-unbound, details-ai, details-ai-direct, details-ai-group, details-ai-both, details-ai-paused, details-ai-off, details-ai-auto-log, details-ai-auto-log-allowed, details-ai-down, details-ai-unavailable, collapsed, hosts-ai, hosts-ai-paused, hosts-iap, hosts-group, hosts-move, hosts-selecting, hosts-attention, hosts-attention-route, hosts-recent, hosts-recent-empty; host, host-end, host-iap, host-iap-options, host-duplicate, new-host, new-iap-host, new-ssm-host, new-ssm-host-unchosen, new-ssm-host-no-profiles, aws, aws-none, aws-unchecked, aws-enrolled, aws-signing-in, aws-sso, aws-ec2, aws-ec2-expanded, aws-ec2-unbound, aws-ec2-new, aws-ec2-reading, aws-ec2-empty, aws-ec2-failed, aws-ec2-many, aws-rds, aws-rds-expanded, aws-rds-empty, aws-rds-failed, new-key, group, new-group; keys…, key-…, databases, databases-empty, databases-earlier, database, database-server, database-unsupported, database-grant, database-server-grant, database-create-tunnel, ports, new-database…, database-edit…, activity…, tunnels, new-tunnel, cloud…, sync…, import…, settings-…, ask-…, workspace-….");
            return;
        }
    };
    let state = document.to_owned();
    cx.defer(move |cx| {
        if let Err(error) = show_workspace(action, None, cx) {
            eprintln!("{error}");
        }
        // The Workspace shows a state of its own by the name after `workspace-`.
        if let (Some(state), Some((handle, view))) =
            (state.strip_prefix("workspace-"), cx.global::<Windows>().workspace.clone())
        {
            let _ = handle.update(cx, |_, window, cx| {
                view.update(cx, |workspace, cx| workspace.preview(state, window, cx))
            });
        }
    });
}

/// Shows the Workspace window with Quick connect open over it, as the web interface's shortcut does from either window.
pub(crate) fn quick_connect(display: Option<DisplayId>, cx: &mut App) {
    let display = display.or_else(|| active_display(cx));
    if let Err(error) = show_workspace(Open::QuickConnect, display, cx) {
        eprintln!("{error}");
        open(display, cx);
    }
}

pub(crate) fn open_tray_host(id: String, cx: &mut App) {
    let display = active_display(cx);
    if show_workspace(Open::Host(id, false), display, cx).is_err() {
        open(display, cx);
    }
}

/// How many tunnels and how many database ports run on this device.
pub(crate) fn running(cx: &App) -> (usize, usize) {
    match &cx.global::<Windows>().source {
        Source::Owned { core, .. } => (core.active_tunnels(), core.active_database_ports()),
        _ => (0, 0),
    }
}

/// Whether `window`, which holds no editor of its own, may close now. Closing the last window quits Lunport, which asks
/// first while tunnels or database ports run.
pub(crate) fn last_window_may_close(window: &mut Window, cx: &mut App) -> bool {
    if !crate::system::last_window(window, cx) {
        return true;
    }
    let (tunnels, databases) = running(cx);
    let ending = Ending {
        tunnels,
        databases,
        ..Default::default()
    };
    match ending.question(true) {
        Some(question) => {
            quit::ask(question, window, cx);
            false
        }
        None => true,
    }
}

/// Quits Lunport, once the person has agreed to what that ends: open sessions, tunnels and database ports that run, and
/// changes an editor holds.
pub(crate) fn request_quit(cx: &mut App) {
    // The command can arrive while the window in front is being updated, when that window can be neither read nor asked.
    cx.defer(|cx| when_agreed(crate::updates::installs_on_quit(cx), |_, cx| cx.quit(), cx));
}

/// Runs `then` with what a restart for an update ends, once the person has agreed to that. The restart comes later, so
/// `ends_only` says then whether it still ends no more.
pub(crate) fn agree_to_update(then: impl FnOnce(Ending, &mut App) + 'static, cx: &mut App) {
    cx.defer(|cx| when_agreed(true, then, cx));
}

/// Whether quitting now ends nothing beyond what was `agreed`, and nothing has to finish first.
pub(crate) fn ends_only(agreed: &Ending, cx: &App) -> bool {
    ending(cx).is_some_and(|ending| !ending.exceeds(agreed))
}

/// What quitting now would end. `None` while a file transfer runs, which quitting waits for, and while a window is already
/// asking about its own closing.
fn ending(cx: &App) -> Option<Ending> {
    let windows = cx.global::<Windows>();
    let mut ending = Ending::default();
    (ending.tunnels, ending.databases) = running(cx);
    if let Some(view) = windows.workspace.as_ref().and_then(|(_, view)| view.upgrade()) {
        ending.sessions = view.read(cx).sessions_at_quit(cx)?;
    }
    if let Some(view) = windows.connections.as_ref().and_then(|(_, view)| view.upgrade()) {
        let view = view.read(cx);
        // The library window is already asking whether its changes may be dropped.
        if view.closing {
            return None;
        }
        ending.unsaved = view.unsaved(cx);
    }
    Some(ending)
}

fn when_agreed(installs_update: bool, then: impl FnOnce(Ending, &mut App) + 'static, cx: &mut App) {
    let (workspace, library) = {
        let windows = cx.global::<Windows>();
        (
            windows.workspace.clone().filter(|(_, view)| view.upgrade().is_some()),
            windows.connections.clone().filter(|(_, view)| view.upgrade().is_some()),
        )
    };
    let Some(mut ending) = ending(cx) else {
        if let Some((handle, view)) = &workspace {
            let _ = handle.update(cx, |_, window, cx| {
                view.update(cx, |this, cx| this.say_what_holds_quitting(window, cx))
            });
        }
        return;
    };
    ending.installs_update = installs_update;
    let Some(question) = ending.question(false) else {
        then(ending, cx);
        return;
    };
    // The Workspace answers for its sessions; otherwise the window in front asks, as it does for an update, which is
    // chosen there.
    let asked = workspace
        .as_ref()
        .filter(|_| ending.sessions > 0 && !installs_update)
        .map(|(handle, _)| *handle)
        .or_else(|| cx.active_window())
        .or(library.map(|(handle, _)| handle))
        .or(workspace.map(|(handle, _)| handle))
        .or_else(|| cx.windows().into_iter().next())
        .filter(|handle| cx.windows().contains(handle));
    let Some(asked) = asked else {
        then(ending, cx);
        return;
    };
    let _ = asked.update(cx, |_, window, cx| {
        crate::system::reveal(window, cx);
        quit::ask_then(question, window, cx, move |cx| then(ending, cx));
    });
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
    let (window, view) = workspace.ok_or(tr("Could not open Workspace."))?;
    window
        .update(cx, |_, window, cx| {
            crate::system::reveal(window, cx);
            view.update(cx, |workspace, cx| {
                workspace.from_connections(action, window, cx)
            })
        })
        .and_then(|r| r)
        .map_err(|_| tr("Could not open Workspace.").to_string())
}

enum CloudRoute {
    /// Who the host's route signs in to Google as.
    Iap(GoogleIdentity),
    Ssm { label: String, profile: Option<String> },
}

impl CloudRoute {
    fn from_kind(kind: &lunport_service::desktop_core::cloud::TransportKind, profile: Option<String>) -> Self {
        use lunport_service::desktop_core::cloud::TransportKind;
        match kind {
            TransportKind::GcpIap { .. } => Self::Iap(kind.google().unwrap_or_default()),
            TransportKind::AwsSsm { account_id, region, instance } =>
                Self::Ssm { label: format!("{account_id} · {region} · {instance}"), profile },
        }
    }

    fn provider(&self) -> &'static str {
        match self {
            Self::Iap(_) => "IAP",
            Self::Ssm { .. } => "AWS SSM",
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Iap(who) => crate::workspace::identity_label(who),
            Self::Ssm { label, .. } => label.clone(),
        }
    }
}

pub(crate) fn check_label(host: &lunport_service::desktop_core::EditableHost, busy: bool) -> &'static str {
    use lunport_service::desktop_core::cloud::TransportKind;
    if busy {
        return tr("Checking…");
    }
    match host.route.as_ref().map(|route| &route.kind) {
        Some(TransportKind::GcpIap { .. }) => tr("Check through IAP"),
        Some(TransportKind::AwsSsm { .. }) => tr("Check SSH via SSM"),
        None => tr("Check port"),
    }
}

/// A saved host as its card shows it.
struct HostCard {
    id: String,
    name: String,
    address: String,
    user: String,
    group: Option<String>,
    /// The names of the Groups the host is in, outermost first.
    path: String,
    tags: Vec<String>,
    /// Whether the host has what a connection needs.
    ready: bool,
    /// What keeps it from connecting, when something does.
    readiness: &'static str,
    /// What to change about its saved route, when that is what keeps it.
    problem: Option<String>,
    cloud: Option<CloudRoute>,
    port: u16,
    authentication: String,
    notes: String,
    /// When the last connection to it opened, in milliseconds since the Unix epoch, when it is one of the recent ones.
    recent: Option<u64>,
    /// How the host stands for AI clients, when AI access was read and lists it.
    ai: Option<settings::access::HostAccess>,
}

/// A Group as the browse column lists it.
struct GroupRow {
    id: String,
    name: String,
    parent: Option<String>,
    /// The names of the Groups it is in and its own, outermost first.
    path: String,
    /// The hosts directly in it.
    hosts: usize,
}

/// A saved SSH key as its row and its details show it.
#[derive(Clone)]
struct KeyCard {
    id: String,
    name: String,
    kind: String,
    fingerprint: String,
    public_key: String,
    available: bool,
    /// The names of the hosts that sign in with the key.
    used_by: Vec<String>,
}

struct Entries {
    catalog: Catalog,
    hosts: Vec<HostCard>,
    groups: Vec<GroupRow>,
    keys: Vec<KeyCard>,
    editable: bool,
    /// What the status bar says of sync, and what its button offers.
    sync: Option<(String, &'static str)>,
    /// The sync status the summary was read from: its Sync now runs a round against it when a round can run.
    sync_status: Option<lunport_service::desktop_core::sync_ui::Status>,
    /// The library the cards were read from, which an editor opens on. A library read through another program has none.
    snapshot: Option<lunport_service::desktop_core::LibrarySnapshot>,
    /// Whether AI clients are served on this device and how their requests are reviewed, read with the library so that every
    /// card and the details say the same. A library read through another program has neither.
    ai: Option<(settings::access::Service, lunport_service::desktop_core::ai::ApprovalMode)>,
}

/// The editor open over the window's right edge, and what follows its saving and closing.
struct Drawer {
    editor: Entity<RecordsEditor>,
    _events: [gpui::Subscription; 6],
}

/// The Group editor open over the middle of the window, and what follows its saving and closing.
struct GroupDialog {
    editor: Entity<GroupEditor>,
    _events: [gpui::Subscription; 2],
}

/// The saved workspaces dialog over the current page.
struct SavedWorkspaces {
    page: LibraryPage,
    _closed: gpui::Subscription,
}

impl Entries {
    fn load(source: &Source) -> Result<Self, String> {
        match source {
            Source::Owned { core, .. } => {
                let snapshot = core.snapshot()?;
                // The record of recent connections is optional: without it, Recent is empty.
                let recent = core.recent_connections().unwrap_or_default();
                let names: std::collections::HashMap<&str, (&str, Option<&str>)> = snapshot
                    .groups
                    .entries
                    .iter()
                    .map(|group| {
                        (
                            group.group.id.as_str(),
                            (
                                group.group.payload.name.as_str(),
                                group.group.payload.parent_id.as_deref(),
                            ),
                        )
                    })
                    .collect();
                let path = |group: Option<&str>| {
                    let mut names_outward = Vec::new();
                    let mut next = group;
                    // A Group names its parent; a damaged chain ends where it would repeat.
                    while let Some((name, parent)) = next.and_then(|id| names.get(id)) {
                        if names_outward.len() > names.len() {
                            break;
                        }
                        names_outward.push(*name);
                        next = *parent;
                    }
                    names_outward.reverse();
                    names_outward.join(" / ")
                };
                // The Groups a host is in, nearest first: the first of them that is allowed is where its access comes from.
                let chain = |group: Option<&str>| {
                    let mut inward: Vec<(&str, &str)> = Vec::new();
                    let mut next = group;
                    while let Some((id, (name, parent))) = next.and_then(|id| names.get_key_value(id)) {
                        if inward.len() > names.len() {
                            break;
                        }
                        inward.push((*id, *name));
                        next = *parent;
                    }
                    inward
                };
                let access = settings::access::Reading::take(core);
                let hosts = snapshot
                    .hosts
                    .iter()
                    .map(|host| HostCard {
                        id: host.id.clone(),
                        name: host.draft.alias.clone(),
                        address: host.effective_address.clone(),
                        user: host.draft.user.clone(),
                        path: path(host.group_id.as_deref()),
                        group: host.group_id.clone(),
                        tags: host.details.tags.clone(),
                        ready: host.ready,
                        readiness: host.readiness,
                        problem: host.problem.clone(),
                        cloud: host.route.as_ref().map(|route| {
                            use lunport_service::desktop_core::cloud::TransportKind;
                            let profile = match &route.kind {
                                TransportKind::AwsSsm { account_id, region, instance } if !SsmDraft::previewing() =>
                                    lunport_service::aws::bound_profile(account_id, region, instance).ok(),
                                TransportKind::AwsSsm { .. } | TransportKind::GcpIap { .. } => None,
                            };
                            CloudRoute::from_kind(&route.kind, profile)
                        }),
                        port: host.effective_port,
                        authentication: host.auth_label.clone(),
                        notes: host.details.notes.clone(),
                        recent: recent.get(&host.id).copied(),
                        ai: access.as_ref().ok().and_then(|access| {
                            settings::access::HostAccess::of(&access.rows, &host.id, &chain(host.group_id.as_deref()))
                        }),
                    })
                    .collect();
                let groups = snapshot
                    .groups
                    .ordered()
                    .into_iter()
                    .map(|(_, group)| GroupRow {
                        id: group.group.id.clone(),
                        name: group.group.payload.name.clone(),
                        parent: group.group.payload.parent_id.clone(),
                        path: path(Some(group.group.id.as_str())),
                        hosts: snapshot
                            .hosts
                            .iter()
                            .filter(|host| host.group_id.as_deref() == Some(group.group.id.as_str()))
                            .count(),
                    })
                    .collect();
                let sync_status = core.sync_status().ok();
                Ok(Self {
                    catalog: crate::workspace::owned::catalog(&snapshot),
                    hosts,
                    groups,
                    editable: !snapshot.account_locked,
                    sync: sync_status.as_ref().map(crate::workspace::sync::summary),
                    sync_status,
                    keys: snapshot
                        .keys
                        .iter()
                        .map(|key| KeyCard {
                            id: key.id.clone(),
                            name: key.name.clone(),
                            kind: key.kind.clone(),
                            fingerprint: key.fingerprint.clone(),
                            public_key: key.public_key().to_owned(),
                            available: key.available,
                            used_by: keys::used_by(&snapshot.hosts, &key.id),
                        })
                        .collect(),
                    snapshot: Some(snapshot),
                    ai: Some(access.map_or(
                        (settings::access::Service::Unknown, Default::default()),
                        |access| (access.service, access.mode),
                    )),
                })
            }
            Source::Backend(path) => Ok(Self::of_catalog(backend::catalog(path)?)),
            Source::Smoke => Ok(Self::of_catalog(Catalog {
                hosts: vec![Host {
                    id: "web-1".into(),
                    name: "web-1".into(),
                    address: "localhost".into(),
                }],
                databases: vec![databases::smoke_database()],
            })),
        }
    }

    /// A library read through another program names its hosts and databases only.
    fn of_catalog(catalog: Catalog) -> Self {
        Self {
            hosts: catalog
                .hosts
                .iter()
                .map(|host| HostCard {
                    id: host.id.clone(),
                    name: host.name.clone(),
                    address: host.address.clone(),
                    user: String::new(),
                    group: None,
                    path: String::new(),
                    tags: Vec::new(),
                    ready: true,
                    readiness: tr("Ready"),
                    problem: None,
                    cloud: None,
                    port: 22,
                    authentication: String::new(),
                    notes: String::new(),
                    recent: None,
                    ai: None,
                })
                .collect(),
            catalog,
            groups: Vec::new(),
            keys: Vec::new(),
            editable: false,
            sync: None,
            sync_status: None,
            snapshot: None,
            ai: None,
        }
    }

    fn visible_hosts(&self, scope: &Scope, query: &str) -> Vec<(usize, &HostCard)> {
        let mut shown: Vec<_> = self
            .hosts
            .iter()
            .enumerate()
            .filter(|(_, host)| scope.holds(host, &self.groups) && host.matches(query))
            .collect();
        if *scope == Scope::Recent {
            shown.sort_by(|(_, a), (_, b)| b.recent.cmp(&a.recent).then_with(|| a.name.cmp(&b.name)));
        }
        shown
    }

    /// Every tag in use with the number of hosts that carry it, by name.
    fn tags(&self) -> Vec<(&str, usize)> {
        let mut counts = std::collections::BTreeMap::new();
        for tag in self.hosts.iter().flat_map(|host| &host.tags) {
            *counts.entry(tag.as_str()).or_insert(0) += 1;
        }
        counts.into_iter().collect()
    }
}

impl HostCard {
    /// A host is found by its name, address, user, cloud route, Groups or tags.
    fn matches(&self, query: &str) -> bool {
        matches_text(
            query,
            &[&self.name, &self.address, &self.user, &self.path, &self.tags.join(" "),
                &self.cloud.as_ref().map(CloudRoute::label).unwrap_or_default(), self.cloud.as_ref().map_or("", CloudRoute::provider)],
        )
    }
}

/// The library page the window shows.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Page {
    Hosts,
    Keys,
    Activity,
    Tunnels,
    Databases,
    Cloud,
    Aws,
    Sync,
    /// Importing hosts and Groups, with the dialog of saved workspaces and exports.
    LibraryFiles,
}

/// The hosts the browse column narrows the page to.
#[derive(Clone, PartialEq, Eq)]
enum Scope {
    All,
    /// The hosts connected to most recently, newest first.
    Recent,
    NeedsAttention,
    Group(String),
    Ungrouped,
    Tag(String),
}

impl Scope {
    fn holds(&self, host: &HostCard, groups: &[GroupRow]) -> bool {
        match self {
            Self::All => true,
            Self::Recent => host.recent.is_some(),
            Self::NeedsAttention => !host.ready,
            Self::Ungrouped => host.group.is_none(),
            Self::Tag(tag) => host.tags.contains(tag),
            // A Group lists the hosts directly in it; its subgroups are in the browse column.
            Self::Group(id) => {
                groups.iter().any(|group| &group.id == id) && host.group.as_deref() == Some(id.as_str())
            }
        }
    }

    /// The collection a host that was just created is shown in: the one on the page when it holds the host, otherwise the
    /// host's own Group, or every host for a host in no Group.
    fn showing(&self, host: &HostCard, groups: &[GroupRow]) -> Scope {
        if self.holds(host, groups) {
            return self.clone();
        }
        match &host.group {
            Some(id) if groups.iter().any(|group| &group.id == id) => Scope::Group(id.clone()),
            _ => Scope::All,
        }
    }
}

/// A refused move, tag or delete of a host, as the person reads it. The library answers a refusal in its own terms, which
/// name a record's fields rather than what to do.
fn organize_refusal(error: &str) -> String {
    if error.starts_with("RevisionConflict") {
        tr("This host changed since its menu opened. Refresh and reopen its menu to review the latest saved version.").into()
    } else if error.contains("MissingJump") {
        tr("Another host connects through this host, so it cannot be removed. Change that host’s route first.").into()
    } else if error.ends_with('.') {
        // The library's own sentences end in a full stop; its other refusals are a record error's name and fields.
        error.to_owned()
    } else {
        tr("Could not change this host. Refresh and reopen its menu to review the latest saved version.").into()
    }
}

struct Connections {
    search: Entity<InputState>,
    entries: Option<Entries>,
    loading: bool,
    pending_refresh: bool,
    error: Option<String>,
    page: Page,
    scope: Scope,
    /// The host whose card is chosen.
    selected: Option<String>,
    /// A host the editor just created, chosen and brought into view once the library lists it.
    reveal: Option<String>,
    /// Where the Hosts page is scrolled to, and the card that was last brought into view in it.
    hosts_scroll: gpui::ScrollHandle,
    revealed: Option<(String, gpui::ScrollAnchor)>,
    /// The host whose details the page shows over its right edge.
    inspected: Option<String>,
    host_check: Option<hosts::HostCheck>,
    next_host_check: u64,
    /// The change to a host's AI access the details last made: under way, or what went wrong with it.
    ai_change: Option<hosts::AiChange>,
    /// A state of AI access the interface preview shows in place of what the owner says, with the host it shows it for.
    #[cfg(debug_assertions)]
    ai_preview: Option<(settings::access::Service, String)>,
    /// The Groups of the browse column whose subgroups are shown.
    expanded: std::collections::HashSet<String>,
    /// Whether the cards are being chosen to organise several hosts at once, and which are.
    selecting: bool,
    checked: std::collections::BTreeSet<String>,
    /// The dialog that moves, tags or deletes hosts, and what went wrong the last time one was applied.
    organize: Option<hosts::Organize>,
    organize_error: Option<String>,
    /// The field that narrows the browse column's Groups and tags.
    find: Entity<InputState>,
    navigation_collapsed: bool,
    compact_browse_open: bool,
    groups_open: bool,
    tags_open: bool,
    drawer: Option<Drawer>,
    group: Option<GroupDialog>,
    transfer: Option<SavedWorkspaces>,
    /// The terminals installed on this computer that connections can open in.
    terminals: Vec<lunport_service::desktop_core::system::TerminalInfo>,
    /// The Keys page's search, chosen key and open dialog.
    keys: keys::KeysState,
    /// The pages that are views of their own, each made when it is first shown and kept while the window is open.
    pages: std::collections::HashMap<Page, LibraryPage>,
    databases: Option<Entity<database_page::DatabasesPage>>,
    /// Whether the status bar's Sync now is running a round.
    syncing: bool,
    /// Whether the window is asking if unsaved changes may be dropped before it closes.
    closing: bool,
}

impl Connections {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| {
            crate::i18n::input("Search name, address, user, account or tag…", window, cx)
        });
        let find = cx.new(|cx| crate::i18n::input("Find groups or tags…", window, cx));
        cx.subscribe(&find, |_, _, event, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        })
        .detach();
        search.update(cx, |input, cx| input.focus(window, cx));
        cx.subscribe_in(&search, window, |view, _, event, w, cx| match event {
            InputEvent::Change => cx.notify(),
            InputEvent::PressEnter { .. } => {
                if let Some(action) = view.search_action(cx) {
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
                crate::updates::activated(cx);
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
            page: Page::Hosts,
            scope: Scope::All,
            selected: None,
            reveal: None,
            hosts_scroll: gpui::ScrollHandle::new(),
            revealed: None,
            inspected: None,
            host_check: None,
            next_host_check: 0,
            ai_change: None,
            #[cfg(debug_assertions)]
            ai_preview: None,
            expanded: Default::default(),
            selecting: false,
            checked: Default::default(),
            organize: None,
            organize_error: None,
            find,
            navigation_collapsed: false,
            compact_browse_open: false,
            groups_open: true,
            tags_open: true,
            drawer: None,
            group: None,
            transfer: None,
            terminals: lunport_service::desktop_core::system::detect_terminals(),
            keys: keys::KeysState::new(window, cx),
            pages: Default::default(),
            databases: None,
            syncing: false,
            closing: false,
        };
        view.refresh(cx);
        view
    }

    /// The status bar's Sync now, as the web interface's: one round against the status the bar shows, then the library is read
    /// again. A failure is reported as the web interface's "Could not start sync".
    fn sync_now(
        &mut self,
        status: lunport_service::desktop_core::sync_ui::Status,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Source::Owned { core, .. } = &cx.global::<Windows>().source else {
            return;
        };
        let core = core.clone();
        if self.syncing {
            return;
        }
        self.syncing = true;
        cx.notify();
        let work = cx.background_executor().spawn(async move {
            core.run_sync_action(status, lunport_service::desktop_core::sync_ui::SyncAction::SyncNow)
                .await
        });
        cx.spawn_in(window, async move |view, cx| {
            let result = work.await;
            let _ = view.update_in(cx, |view, window, cx| {
                view.syncing = false;
                view.refresh(cx);
                if let Err(error) = result {
                    let detail = crate::ai_request::reveal(&error);
                    let _ = window.prompt(
                        gpui::PromptLevel::Critical,
                        tr("Could not start sync"),
                        Some(&detail),
                        &[tr("OK")],
                        cx,
                    );
                }
            });
        })
        .detach();
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        if self.loading {
            self.pending_refresh = true;
            return;
        }
        let source = cx.global::<Windows>().source.clone();
        self.loading = true;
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
                    Ok(entries) => {
                        // A Group or tag that is gone leaves the page on every host.
                        let gone = match &view.scope {
                            Scope::Group(id) => !entries.groups.iter().any(|group| &group.id == id),
                            Scope::Tag(tag) => !entries.tags().iter().any(|(name, _)| name == tag),
                            _ => false,
                        };
                        if gone {
                            view.scope = Scope::All;
                        }
                        if view
                            .selected
                            .as_ref()
                            .is_some_and(|id| !entries.hosts.iter().any(|host| &host.id == id))
                        {
                            view.selected = None;
                        }
                        if view
                            .inspected
                            .as_ref()
                            .is_some_and(|id| !entries.hosts.iter().any(|host| &host.id == id))
                        {
                            view.inspected = None;
                        }
                        view.checked.retain(|id| entries.hosts.iter().any(|host| &host.id == id));
                        view.entries = Some(entries);
                        #[cfg(debug_assertions)]
                        view.make_up_ai();
                    }
                    Err(error) => {
                        view.entries = None;
                        view.error = Some(error);
                    }
                }
                view.settle_ai_change();
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Opens the editor `action` asks for in the drawer, and gives back an action that is not for the drawer.
    fn edit(&mut self, action: Open, window: &mut Window, cx: &mut Context<Self>) -> Option<Open> {
        let Source::Owned { core, runtime } = cx.global::<Windows>().source.clone() else {
            return Some(action);
        };
        let Some(snapshot) = self
            .entries
            .as_ref()
            .filter(|rows| rows.editable)
            .and_then(|rows| rows.snapshot.as_ref())
        else {
            return Some(action);
        };
        if let Open::NewGroup(_) | Open::EditGroup(_) = &action {
            return self.edit_group(action, core, window, cx);
        }
        let edit = match &action {
            Open::NewHost | Open::NewIapHost | Open::NewSsmHost(_) => Edit::NewHost(None),
            Open::NewHostInGroup(id) => Edit::NewHost(Some(id.clone())),
            Open::NewKey | Open::Key(_) => return self.open_key(action, window, cx),
            Open::EditHost(id) => match snapshot.hosts.iter().find(|host| &host.id == id) {
                Some(host) => Edit::Host(Box::new(host.clone())),
                None => return Some(action),
            },
            Open::DuplicateHost(id) => match snapshot.hosts.iter().find(|host| &host.id == id) {
                Some(host) => Edit::Duplicate(Box::new(host.clone())),
                None => return Some(action),
            },
            _ => return Some(action),
        };
        // An editor that is saving keeps the drawer until it has finished.
        if self
            .drawer
            .as_ref()
            .is_some_and(|drawer| drawer.editor.read(cx).saving())
        {
            return None;
        }
        let editor = cx.new(|cx| RecordsEditor::new(core, runtime, edit, snapshot, window, cx));
        if matches!(action, Open::NewIapHost) {
            editor.update(cx, |editor, cx| editor.start_on_iap(window, cx));
        } else if let Open::NewSsmHost(draft) = action {
            editor.update(cx, |editor, cx| editor.start_on_ssm(draft, window, cx));
        }
        let events = [
            cx.subscribe_in(&editor, window, |_, _, warning: &crate::workspace::BindingFailed, window, cx| {
                let _ = window.prompt(
                    gpui::PromptLevel::Critical,
                    tr("Host saved. Edit it to bind the AWS profile again."),
                    Some(&crate::ai_request::reveal(&warning.0)),
                    &[tr("OK")],
                    cx,
                );
            }),
            cx.subscribe_in(&editor, window, |this, _, _: &Saved, window, cx| {
                this.host_check = None;
                this.close_drawer(window, cx);
                this.refresh(cx);
            }),
            cx.subscribe_in(&editor, window, |this, _, host: &Created, _, cx| {
                // Only the Hosts page lists every host; an editor opened from another page leaves that page as it is.
                if this.page == Page::Hosts {
                    this.reveal = Some(host.0.clone());
                    cx.notify();
                }
            }),
            cx.subscribe_in(&editor, window, |this, _, _: &Closed, window, cx| {
                this.close_drawer(window, cx)
            }),
            cx.subscribe_in(&editor, window, |this, _, host: &Connect, window, cx| {
                this.launch(Open::Host(host.0.clone(), false), window, cx)
            }),
            cx.subscribe_in(&editor, window, |this, _, host: &CreatedConnection, window, cx| {
                this.close_drawer(window, cx);
                this.refresh(cx);
                this.launch(Open::ConnectCreatedHost(host.0.clone()), window, cx);
            }),
        ];
        self.drawer = Some(Drawer {
            editor,
            _events: events,
        });
        cx.notify();
        None
    }

    /// Opens the Group editor `action` asks for, and gives back the action when this window cannot edit it.
    fn edit_group(
        &mut self,
        action: Open,
        core: std::sync::Arc<lunport_service::desktop_core::DesktopCore>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Open> {
        if self.group.as_ref().is_some_and(|group| group.editor.read(cx).saving()) {
            return None;
        }
        let Some(snapshot) = self
            .entries
            .as_ref()
            .filter(|rows| rows.editable)
            .and_then(|rows| rows.snapshot.as_ref())
        else {
            return Some(action);
        };
        let (original, parent) = match &action {
            Open::EditGroup(id) => match snapshot.groups.entries.iter().find(|g| &g.group.id == id) {
                Some(group) => (Some(group.clone()), None),
                None => return None,
            },
            Open::NewGroup(parent) => (None, parent.clone()),
            _ => return Some(action),
        };
        let Some(scope) = original
            .as_ref()
            .map(|g| g.group.scope.clone())
            .or_else(|| snapshot.groups.creation_scope.clone())
        else {
            self.error = Some(tr("The current library is unavailable.").into());
            cx.notify();
            return None;
        };
        let editor = cx.new(|cx| GroupEditor::new(core, snapshot, original, scope, parent.as_deref(), window, cx));
        let events = [
            cx.subscribe_in(&editor, window, |this, _, _: &Saved, window, cx| {
                this.close_group(window, cx);
                this.refresh(cx);
            }),
            cx.subscribe_in(&editor, window, |this, _, _: &Closed, window, cx| this.close_group(window, cx)),
        ];
        editor.read(cx).focus_handle(cx).focus(window);
        self.group = Some(GroupDialog { editor, _events: events });
        cx.notify();
        None
    }

    fn close_group(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.group = None;
        self.search.update(cx, |input, cx| input.focus(window, cx));
        cx.notify();
    }

    fn close_drawer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.drawer = None;
        self.search.update(cx, |input, cx| input.focus(window, cx));
        cx.notify();
    }

    /// Whether one of the window's pages or its editor is in the middle of a change.
    fn saving(&self, cx: &App) -> bool {
        self.pages.values().any(|page| page.busy(cx))
            || self.transfer.as_ref().is_some_and(|transfer| transfer.page.busy(cx))
            || self.keys.working()
            || self.databases.as_ref().is_some_and(|page| page.read(cx).saving(cx))
            || self
                .drawer
                .as_ref()
                .is_some_and(|drawer| drawer.editor.read(cx).saving())
            || self.group.as_ref().is_some_and(|group| group.editor.read(cx).saving())
    }

    /// Whether an editor of this window holds something the person entered that is not saved.
    fn unsaved(&self, cx: &App) -> bool {
        self.drawer
            .as_ref()
            .is_some_and(|drawer| drawer.editor.read(cx).edited(cx))
            || self.group.as_ref().is_some_and(|group| group.editor.read(cx).edited(cx))
            || self.key_drafted(cx)
            || self.databases.as_ref().is_some_and(|page| page.read(cx).unsaved(cx))
            || self.pages.values().any(|page| page.unsaved(cx))
    }

    /// Whether the window may close now. An editor that holds unsaved changes asks first, and so does closing the last
    /// window while tunnels or database ports run, because that quits Lunport.
    fn may_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let unsaved = self.unsaved(cx);
        if crate::system::last_window(window, cx) {
            let (tunnels, databases) = running(cx);
            let ending = Ending {
                sessions: 0,
                tunnels,
                databases,
                unsaved,
                installs_update: false,
            };
            if ending.stops_connections()
                && let Some(question) = ending.question(true)
            {
                quit::ask(question, window, cx);
                return false;
            }
        }
        if !unsaved {
            return true;
        }
        if std::mem::replace(&mut self.closing, true) {
            return false;
        }
        let question = Question::discard();
        let answer = window.prompt(
            gpui::PromptLevel::Warning,
            question.title,
            question.detail.as_deref(),
            &question.answers,
            cx,
        );
        cx.spawn_in(window, async move |view, cx| {
            let discard = answer.await.ok() == Some(1);
            let _ = view.update_in(cx, |view, window, _| {
                view.closing = false;
                if discard {
                    window.remove_window();
                }
            });
        })
        .detach();
        false
    }

    /// Chooses a host the editor just created and brings its card into view, once the library lists it: in the collection
    /// on the page when that holds the host, otherwise in its Group or among every host, and with the search cleared when
    /// the search would hide it.
    fn reveal_created(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.reveal.clone() else {
            return;
        };
        let query = self.query(cx);
        let Some((scope, hidden)) = self.entries.as_ref().and_then(|entries| {
            let host = entries.hosts.iter().find(|host| host.id == id)?;
            Some((self.scope.showing(host, &entries.groups), !host.matches(&query)))
        }) else {
            return;
        };
        self.reveal = None;
        self.scope = scope;
        if hidden {
            self.search.update(cx, |input, cx| input.set_value("", window, cx));
        }
        self.selected = Some(id.clone());
        self.inspected = None;
        let anchor = gpui::ScrollAnchor::for_handle(self.hosts_scroll.clone());
        // The anchor learns where its card is as this frame is drawn; the next frame scrolls there and is drawn again.
        anchor.scroll_to(window, cx);
        window.on_next_frame(|window, _| window.refresh());
        self.revealed = Some((id, anchor));
    }

    /// Shows one of the window's pages, making the view of a page that has one the first time.
    fn show(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        self.page = page;
        self.compact_browse_open = false;
        self.selected = None;
        self.inspected = None;
        self.reveal = None;
        if !self.pages.contains_key(&page)
            && let Source::Owned { core, runtime } = cx.global::<Windows>().source.clone()
        {
            let made = match page {
                Page::Tunnels => Some(pages::tunnels(core, cx)),
                Page::Aws => Some(aws::page(window, cx)),
                Page::Cloud => Some(pages::cloud(core, runtime, window, cx)),
                Page::Sync => Some(pages::sync(core, window, cx)),
                Page::LibraryFiles => Some(pages::library_files(core, window, cx, |this, window, cx| {
                    // Every host, so that the imported ones are among them whichever collection was shown before.
                    this.scope = Scope::All;
                    this.show(Page::Hosts, window, cx);
                })),
                Page::Activity => Some(LibraryPage::idle(settings::activity_page(window, cx))),
                Page::Hosts | Page::Keys | Page::Databases => None,
            };
            if let Some(made) = made {
                self.pages.insert(page, made);
            }
        }
        if page == Page::Databases && self.databases.is_none() {
            let (source, connections) = (cx.global::<Windows>().source.clone(), cx.weak_entity());
            self.databases = Some(cx.new(|cx| database_page::DatabasesPage::new(connections, &source, window, cx)));
        }
        cx.notify();
    }

    /// Shows the page `action` asks for, and gives back an action that is not for one of the window's pages.
    fn page_of(&mut self, action: Open, window: &mut Window, cx: &mut Context<Self>) -> Option<Open> {
        let owned = matches!(cx.global::<Windows>().source, Source::Owned { .. });
        if let (Open::ExportLibrary, Source::Owned { core, .. }) = (&action, cx.global::<Windows>().source.clone()) {
            pages::export_library(core, window, cx);
            return None;
        }
        if let (Open::SavedWorkspaces, Source::Owned { core, .. }) = (&action, cx.global::<Windows>().source.clone()) {
            if self.transfer.is_none() {
                let (page, closed) = pages::saved_workspaces(core, window, cx, |this, import, window, cx| {
                    this.transfer = None;
                    if import {
                        this.show(Page::LibraryFiles, window, cx);
                    }
                    cx.notify();
                });
                self.transfer = Some(SavedWorkspaces { page, _closed: closed });
                cx.notify();
            }
            return None;
        }
        if owned && matches!(action, Open::BrowseRds | Open::BrowseEc2) {
            self.show(Page::Aws, window, cx);
            if let Some(page) = self.pages.get(&Page::Aws) {
                if matches!(action, Open::BrowseRds) {
                    aws::browse_rds(page, window, cx);
                } else {
                    aws::browse_ec2(page, window, cx);
                }
            }
            return None;
        }
        let page = match &action {
            Open::Tunnels if owned => Page::Tunnels,
            Open::Aws if owned => Page::Aws,
            Open::Cloud if owned => Page::Cloud,
            Open::Sync if owned => Page::Sync,
            Open::LibraryFiles if owned => Page::LibraryFiles,
            Open::Activity if owned => Page::Activity,
            Open::Keys => Page::Keys,
            _ => return Some(action),
        };
        self.show(page, window, cx);
        None
    }

    /// Opens `action`: a host or a key to edit in this window's drawer, a page of the library in this window, anything else in
    /// the Workspace.
    fn launch(&mut self, action: Open, window: &mut Window, cx: &mut Context<Self>) {
        let Some(action) = self.edit(action, window, cx) else {
            return;
        };
        let Some(action) = self.database_action(action, window, cx) else {
            return;
        };
        let Some(action) = self.page_of(action, window, cx) else {
            return;
        };
        let Some(action) = self.open_outside(action, cx) else {
            return;
        };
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

    /// Starts a plain connection in the terminal app chosen in Settings and remembers it among the recent hosts, without showing
    /// the Workspace, which would have nothing to show for it. Gives back every other action.
    fn open_outside(&mut self, action: Open, cx: &mut Context<Self>) -> Option<Open> {
        let external = settings::external_terminal(cx);
        if !opens_outside(&action, external.is_some()) {
            return Some(action);
        }
        let (Some((terminal, new_tab)), Open::Host(host, _), Source::Owned { core, .. }) =
            (external, &action, cx.global::<Windows>().source.clone())
        else {
            return Some(action);
        };
        let host = host.clone();
        let launch = cx.background_executor().spawn(async move {
            core.open_external_terminal(&host, terminal.as_deref(), new_tab)?;
            let _ = core.record_connection(&host);
            Ok::<(), String>(())
        });
        self.error = None;
        cx.spawn(async move |view, cx| {
            if let Err(error) = launch.await {
                let _ = view.update(cx, |this, cx| {
                    this.error = Some(error);
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
        None
    }

    fn query(&self, cx: &App) -> String {
        self.search.read(cx).value().trim().to_lowercase()
    }

    fn search_action(&self, cx: &App) -> Option<Open> {
        if self.page != Page::Hosts
            || self.selecting
            || self.compact_browse_open
            || self.drawer.is_some()
            || self.group.is_some()
            || self.transfer.is_some()
            || self.organize.is_some()
        {
            return None;
        }
        let rows = self.entries.as_ref()?;
        let visible = rows.visible_hosts(&self.scope, &self.query(cx));
        host_search_action(&visible, self.selected.as_deref(), rows.editable)
    }
}

fn host_search_action(visible: &[(usize, &HostCard)], selected: Option<&str>, editable: bool) -> Option<Open> {
    let (_, host) = visible
        .iter()
        .find(|(_, host)| Some(host.id.as_str()) == selected)
        .or_else(|| visible.first())?;
    Some(open_host_action(&host.id, host.ready, editable, false))
}

/// Whether the library window starts `action` itself in the terminal app chosen in Settings, leaving the Workspace where it
/// is: a plain connection to a host, when such an app is chosen (`external`). tmux and Files are drawn in the Workspace.
fn opens_outside(action: &Open, external: bool) -> bool {
    external && matches!(action, Open::Host(_, false))
}

/// What is asked before one saved host is deleted, from its card or from its editor: the question and what deleting does.
/// `synced` is whether the host is the library's, which the other devices hold too.
pub(crate) fn delete_host_question(name: &str, synced: bool) -> (&'static str, String) {
    let sync = if synced { tr(" This change syncs to your other devices.") } else { "" };
    (
        tr("Delete host?"),
        message("{0} will be removed from your library with its saved route. The server and saved keys are kept.{1}", &[&name, &sync]),
    )
}

/// What the details of a host that cannot connect yet say under the reason its card gives: `problem` where its saved route says what
/// to change. `editable` is whether the library can be changed here, which is what puts Edit beside the buttons the note speaks of.
fn attention_note(editable: bool, problem: Option<&str>) -> String {
    match (problem, editable) {
        (Some(problem), true) => message("Connect and tmux are off until this is fixed. {0}", &[&problem]),
        (Some(problem), false) => message("Connect and tmux are off until this is fixed, on a device that can change the library. {0}", &[&problem]),
        (None, true) => tr("Connect and tmux are off until this is fixed. Choose Edit to review this host’s settings and key.").into(),
        (None, false) => tr("Connect and tmux are off until this host’s settings and key are reviewed.").into(),
    }
}

fn open_host_action(id: &str, ready: bool, editable: bool, tmux: bool) -> Open {
    if !ready && editable {
        Open::EditHost(id.to_owned())
    } else {
        Open::Host(id.to_owned(), tmux)
    }
}

fn matches_text(query: &str, fields: &[&str]) -> bool {
    query
        .split_whitespace()
        .all(|word| fields.iter().any(|f| f.to_lowercase().contains(word)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_connection_goes_to_the_chosen_terminal_app_without_the_workspace() {
        let web = || "host-web-1".to_owned();
        assert!(opens_outside(&Open::Host(web(), false), true));
        // With the in-app terminal chosen, the Workspace shows the shell.
        assert!(!opens_outside(&Open::Host(web(), false), false));
        // tmux and Files are drawn in the Workspace whichever terminal is chosen.
        assert!(!opens_outside(&Open::Host(web(), true), true));
        assert!(!opens_outside(&Open::HostFiles(web()), true));
    }

    #[test]
    fn deleting_a_host_asks_the_same_question_from_its_card_and_its_editor() {
        assert_eq!(
            delete_host_question("web-1", false),
            (
                "Delete host?",
                "web-1 will be removed from your library with its saved route. The server and saved keys are kept.".to_owned()
            )
        );
        assert_eq!(
            delete_host_question("web-1", true).1,
            "web-1 will be removed from your library with its saved route. The server and saved keys are kept. This change \
             syncs to your other devices."
        );
    }

    #[test]
    fn a_host_that_cannot_connect_says_what_is_off_and_how_to_fix_it() {
        assert_eq!(
            attention_note(true, None),
            "Connect and tmux are off until this is fixed. Choose Edit to review this host’s settings and key."
        );
        // A library that cannot be changed here offers no Edit.
        assert_eq!(
            attention_note(false, None),
            "Connect and tmux are off until this host’s settings and key are reviewed."
        );
        // A route that cannot be followed names the record to change, which may be another host or a Group.
        assert_eq!(
            attention_note(true, Some("The jump host of “web-1” is gone. Edit “web-1”.")),
            "Connect and tmux are off until this is fixed. The jump host of “web-1” is gone. Edit “web-1”."
        );
        assert_eq!(
            attention_note(false, Some("The jump host of “web-1” is gone. Edit “web-1”.")),
            "Connect and tmux are off until this is fixed, on a device that can change the library. The jump host of “web-1” is gone. Edit “web-1”."
        );
    }

    #[test]
    fn a_refused_host_change_says_what_to_do_about_it() {
        assert_eq!(
            organize_refusal("RevisionConflict { id: \"00000000000000a1\", current: RecordRevision(7) }"),
            "This host changed since its menu opened. Refresh and reopen its menu to review the latest saved version."
        );
        assert_eq!(
            organize_refusal("Validation(MissingJump { host_id: \"00000000000000a2\", jump_id: \"00000000000000a1\" })"),
            "Another host connects through this host, so it cannot be removed. Change that host’s route first."
        );
        // What the library already says in a sentence is shown as it is.
        assert_eq!(
            organize_refusal("Restore this device’s access in Sync before editing this library."),
            "Restore this device’s access in Sync before editing this library."
        );
        assert_eq!(
            organize_refusal("OrderingOverflow(\"00000000000000a1\")"),
            "Could not change this host. Refresh and reopen its menu to review the latest saved version."
        );
    }

    #[test]
    fn a_new_host_is_shown_in_a_collection_that_holds_it() {
        let groups = [GroupRow {
            id: "europe".into(),
            name: "europe".into(),
            parent: None,
            path: "europe".into(),
            hosts: 1,
        }];
        let grouped = host("web-1", Some("europe"), &[], true);
        let loose = host("web-2", None, &[], true);
        // The collection on the page stays when the host is in it.
        assert!(Scope::All.showing(&grouped, &groups) == Scope::All);
        assert!(Scope::Group("europe".into()).showing(&grouped, &groups) == Scope::Group("europe".into()));
        assert!(Scope::Ungrouped.showing(&loose, &groups) == Scope::Ungrouped);
        // A host that was never connected to is not one of the recent ones, and has no tag yet.
        assert!(Scope::Recent.showing(&grouped, &groups) == Scope::Group("europe".into()));
        assert!(Scope::Tag("prod".into()).showing(&loose, &groups) == Scope::All);
        assert!(Scope::Group("europe".into()).showing(&loose, &groups) == Scope::All);
    }

    fn host(id: &str, group: Option<&str>, tags: &[&str], ready: bool) -> HostCard {
        HostCard {
            id: id.into(),
            name: id.into(),
            address: format!("{id}.example.com"),
            user: "frank".into(),
            group: group.map(str::to_owned),
            path: String::new(),
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
            ready,
            readiness: if ready { "Ready" } else { "Needs key" },
            problem: None,
            cloud: None,
            port: 22,
            authentication: "SSH key".into(),
            notes: String::new(),
            recent: None,
            ai: None,
        }
    }

    #[test]
    fn only_iap_cards_show_and_match_their_own_google_account() {
        let mut card = host("web-1", None, &[], true);
        assert!(!card.matches("default"));
        card.cloud = Some(CloudRoute::Iap(GoogleIdentity::default()));
        assert!(card.matches("system default"));
        card.cloud = Some(CloudRoute::Iap(GoogleIdentity::new(None, Some("frank@example.com"))));
        assert!(card.matches("web-1 frank@example.com"));
        assert!(!card.matches("default") && !card.matches("ops@example.com") && !card.matches("acme"));
        // The same account under another profile is another sign-in, and the card says which.
        card.cloud = Some(CloudRoute::Iap(GoogleIdentity::new(Some("acme"), Some("frank@example.com"))));
        assert!(card.matches("frank@example.com acme"));
    }

    #[test]
    fn ssm_cards_match_the_provider_and_target_without_a_google_account() {
        let mut card = host("web-1", None, &[], true);
        card.cloud = Some(CloudRoute::from_kind(&lunport_service::desktop_core::cloud::TransportKind::AwsSsm {
            account_id: "123456789012".into(),
            region: "us-east-1".into(),
            instance: "i-0123456789abcdef0".into(),
        }, None));
        assert!(card.matches("aws ssm 123456789012 us-east-1 i-0123"));
        assert!(!card.matches("iap") && !card.matches("system default"));
    }

    #[test]
    fn the_browse_column_narrows_hosts_by_group_tag_and_readiness() {
        let group = |id: &str, parent: Option<&str>| GroupRow {
            id: id.into(),
            name: id.into(),
            parent: parent.map(str::to_owned),
            path: id.into(),
            hosts: 0,
        };
        let groups = [
            group("operations", None),
            group("europe", Some("operations")),
            group("development", None),
        ];
        let inner = host("web-1", Some("europe"), &["prod"], true);
        let outer = host("web-2", Some("development"), &[], false);
        let loose = host("web-3", None, &["prod", "web"], true);
        assert!(Scope::All.holds(&loose, &groups));
        // A Group lists the hosts directly in it, not those of its subgroups.
        assert!(!Scope::Group("operations".into()).holds(&inner, &groups));
        assert!(Scope::Group("europe".into()).holds(&inner, &groups));
        assert!(!Scope::Group("operations".into()).holds(&outer, &groups));
        assert!(Scope::Group("development".into()).holds(&outer, &groups));
        assert!(!Scope::Group("removed".into()).holds(&inner, &groups));
        assert!(Scope::Ungrouped.holds(&loose, &groups) && !Scope::Ungrouped.holds(&inner, &groups));
        assert!(Scope::Tag("web".into()).holds(&loose, &groups) && !Scope::Tag("web".into()).holds(&inner, &groups));
        assert!(Scope::NeedsAttention.holds(&outer, &groups) && !Scope::NeedsAttention.holds(&inner, &groups));
        let mut recent = host("web-4", None, &[], true);
        recent.recent = Some(1);
        assert!(Scope::Recent.holds(&recent, &groups) && !Scope::Recent.holds(&loose, &groups));
        assert!(inner.matches("frank example") && !inner.matches("staging"));
        let entries = Entries {
            catalog: Catalog { hosts: vec![], databases: vec![] },
            hosts: vec![inner, outer, loose],
            groups: Vec::new(),
            keys: Vec::new(),
            editable: true,
            sync: None,
            sync_status: None,
            snapshot: None,
            ai: None,
        };
        assert_eq!(entries.tags(), [("prod", 2), ("web", 1)]);
    }

    #[test]
    fn host_search_uses_the_selected_visible_row_or_the_first_result() {
        let mut outside = host("web-1", None, &[], true);
        outside.recent = Some(3);
        let mut older = host("web-2", None, &["prod"], false);
        older.recent = Some(1);
        let mut newer = host("web-3", None, &["prod"], true);
        newer.recent = Some(2);
        let mut entries = Entries::of_catalog(Catalog { hosts: vec![], databases: vec![] });
        entries.editable = true;
        entries.hosts = vec![outside, older, newer];

        let recent = entries.visible_hosts(&Scope::Recent, "prod");
        assert_eq!(
            recent.iter().map(|(_, host)| host.id.as_str()).collect::<Vec<_>>(),
            ["web-3", "web-2"],
        );
        assert!(matches!(
            host_search_action(&recent, Some("web-1"), true),
            Some(Open::Host(id, false)) if id == "web-3"
        ));
        assert!(matches!(
            host_search_action(&recent, Some("web-2"), true),
            Some(Open::EditHost(id)) if id == "web-2"
        ));

        let tagged = entries.visible_hosts(&Scope::Tag("prod".into()), "web");
        assert!(matches!(
            host_search_action(&tagged, Some("web-1"), false),
            Some(Open::Host(id, false)) if id == "web-2"
        ));

        let empty = entries.visible_hosts(&Scope::Group("missing".into()), "web");
        assert!(host_search_action(&empty, Some("web-1"), true).is_none());
    }
}
