//! The library's own pages, made for the library window to show beside its navigation.
use super::{
    cloud::CloudDocument,
    library_files::{LibraryFiles, TransferEvent},
    sync::SyncDocument,
    tunnels::TunnelDocument,
};
use gpui::{AnyView, App, AppContext, Context, Subscription, Window};
use lunport_service::desktop_core::{DesktopCore, sync_ui::Status};
use std::sync::Arc;
use tokio::runtime::Handle;

/// A page and whether it is in the middle of a change that closing the program would cut short.
pub(crate) struct LibraryPage {
    pub(crate) view: AnyView,
    busy: Box<dyn Fn(&App) -> bool>,
}

impl LibraryPage {
    /// A page that only reads.
    pub(crate) fn idle(view: AnyView) -> Self {
        Self {
            view,
            busy: Box::new(|_| false),
        }
    }

    pub(crate) fn busy(&self, cx: &App) -> bool {
        (self.busy)(cx)
    }
}

pub(crate) fn tunnels(core: Arc<DesktopCore>, cx: &mut App) -> LibraryPage {
    let view = cx.new(|cx| TunnelDocument::new(core, cx));
    LibraryPage {
        view: view.clone().into(),
        busy: Box::new(move |cx| view.read(cx).saving()),
    }
}

/// The Google Cloud page. With `host` it opens on that host's route.
pub(crate) fn cloud(
    core: Arc<DesktopCore>,
    runtime: Handle,
    host: Option<&str>,
    window: &mut Window,
    cx: &mut App,
) -> LibraryPage {
    let view = CloudDocument::open(core, runtime, host, window, cx);
    LibraryPage {
        view: view.clone().into(),
        busy: Box::new(move |cx| view.read(cx).busy()),
    }
}

pub(crate) fn sync<T: 'static>(
    core: Arc<DesktopCore>,
    window: &mut Window,
    cx: &mut Context<T>,
) -> LibraryPage {
    let view = cx.new(|cx| SyncDocument::new(core, window, cx));
    cx.observe(&view, |_, _, cx| cx.notify()).detach();
    LibraryPage {
        view: view.clone().into(),
        busy: Box::new(move |cx| view.read(cx).saving(cx)),
    }
}

/// The latest Sync reading for the Connections status bar, when the Sync page has made one.
pub(crate) fn sync_reading(page: &LibraryPage, cx: &App) -> Option<(Option<Status>, bool)> {
    let view = page.view.clone().downcast::<SyncDocument>().ok()?;
    view.read(cx).status_for_footer()
}

/// The page that imports hosts and Groups.
pub(crate) fn library_files(core: Arc<DesktopCore>, window: &mut Window, cx: &mut App) -> LibraryPage {
    let view = cx.new(|cx| LibraryFiles::new(core, window, cx));
    LibraryPage {
        view: view.clone().into(),
        busy: Box::new(move |cx| view.read(cx).busy),
    }
}

pub(crate) use super::library_files::export_library;

/// Opens the saved workspaces dialog and reports whether it closed to open Import settings.
pub(crate) fn saved_workspaces<T: 'static>(
    core: Arc<DesktopCore>,
    window: &mut Window,
    cx: &mut Context<T>,
    closed: impl Fn(&mut T, bool, &mut Window, &mut Context<T>) + 'static,
) -> (LibraryPage, Subscription) {
    let view = LibraryFiles::dialog(core, window, cx);
    let subscription = cx.subscribe_in(&view, window, move |parent, _, event, window, cx| {
        closed(parent, matches!(event, TransferEvent::Import), window, cx);
    });
    let page = LibraryPage {
        view: view.clone().into(),
        busy: Box::new(move |cx| view.read(cx).busy),
    };
    (page, subscription)
}

pub(crate) fn dismiss_saved_workspaces(page: &LibraryPage, cx: &mut App) {
    if let Ok(view) = page.view.clone().downcast::<LibraryFiles>() {
        view.update(cx, |view, cx| view.close_transfer(false, cx));
    }
}

/// Puts a page in the state the preview names, where the page has one of that name.
#[cfg(debug_assertions)]
pub(crate) fn preview(page: &LibraryPage, state: &str, window: &mut Window, cx: &mut App) {
    let view = page.view.clone();
    let view = match view.downcast::<TunnelDocument>() {
        Ok(view) => return view.update(cx, |view, cx| view.preview(state, window, cx)),
        Err(view) => view,
    };
    let view = match view.downcast::<CloudDocument>() {
        Ok(view) => return view.update(cx, |view, cx| view.preview(state, window, cx)),
        Err(view) => view,
    };
    let view = match view.downcast::<SyncDocument>() {
        Ok(view) => return view.update(cx, |view, cx| view.preview(state, window, cx)),
        Err(view) => view,
    };
    if let Ok(view) = view.downcast::<LibraryFiles>() {
        view.update(cx, |view, cx| view.preview_state(state, window, cx));
    }
}
