//! The library's own pages, made for the library window to show beside its navigation.
use super::{cloud::CloudDocument, library_files::LibraryFiles, sync::SyncDocument, tunnels::TunnelDocument};
use gpui::{AnyView, App, AppContext, Window};
use lunport_service::desktop_core::DesktopCore;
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

pub(crate) fn sync(core: Arc<DesktopCore>, window: &mut Window, cx: &mut App) -> LibraryPage {
    let view = cx.new(|cx| SyncDocument::new(core, window, cx));
    LibraryPage {
        view: view.clone().into(),
        busy: Box::new(move |cx| view.read(cx).saving(cx)),
    }
}

/// The page that imports hosts and Groups, with the dialog of saved workspaces and exports.
pub(crate) fn library_files(core: Arc<DesktopCore>, window: &mut Window, cx: &mut App) -> LibraryPage {
    let view = cx.new(|cx| LibraryFiles::new(core, window, cx));
    LibraryPage {
        view: view.clone().into(),
        busy: Box::new(move |cx| view.read(cx).busy),
    }
}

pub(crate) use super::library_files::export_library;

/// Opens the dialog of saved workspaces and exports over the Import page.
pub(crate) fn open_saved_workspaces(page: &LibraryPage, cx: &mut App) {
    if let Ok(view) = page.view.clone().downcast::<LibraryFiles>() {
        view.update(cx, |view, cx| view.open_transfer(cx));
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
