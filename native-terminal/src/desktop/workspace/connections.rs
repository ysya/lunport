//! Apply launcher requests only after this window has read the current catalog.
use crate::i18n::{message, tr};
use super::{Library, Workspace};
use crate::connections::Open;
use gpui::{Context, Window};

impl Workspace {
    pub(crate) fn from_connections(
        &mut self,
        action: Open,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(action, Open::Workspace) {
            self.focus_tab(self.layout.active, window, cx);
            return;
        }
        // Quick connect lists what is open as well as the library, so it needs no fresh catalog.
        if matches!(action, Open::QuickConnect) {
            self.open_palette(window, cx);
            return;
        }
        if let Open::ConnectCreatedHost(id) = action {
            if self.pending_connections.len() < 32 {
                self.pending_connections.push_back(Open::ConnectReadyHost(id));
                self.refresh(cx);
            } else {
                self.notice = Some(tr("Wait for the workspace to finish loading.").into());
                cx.notify();
            }
            return;
        }
        if matches!(self.library, Library::Loading) {
            if self.pending_connections.len() < 32 {
                self.pending_connections.push_back(action);
            } else {
                self.notice = Some(tr("Wait for the workspace to finish loading.").into());
                cx.notify();
            }
            return;
        }
        match action {
            Open::Host(id, tmux) if self.library.hosts().iter().any(|h| h.id == id) => {
                self.connect_host(&id, tmux, window, cx);
            }
            Open::ConnectReadyHost(id) => {
                let host = self.records.as_ref()
                    .filter(|snapshot| !snapshot.account_locked)
                    .and_then(|snapshot| snapshot.hosts.iter().find(|host| host.id == id));
                match host {
                    Some(host) if host.ready => self.open_shell(&id, window, cx),
                    Some(host) => {
                        self.notice = Some(message("{0} · {1}. Open this host's connection details in Connections.", &[&host.draft.alias, &tr(&host.readiness)]));
                        cx.notify();
                    }
                    None => {
                        self.notice = Some(
                            tr("The new host could not be loaded. Check the host in Connections.").into(),
                        );
                        cx.notify();
                    }
                }
            }
            // The AWS inventory checked the current endpoint and profile. A console
            // with the same record ID might still be connected to an older endpoint.
            Open::OpenRdsConsole(id) if self.library.databases().iter().any(|db| db.id == id && db.supports_console) => {
                self.open_console(&id, window, cx)
            }
            Open::Database(id) if self.library.databases().iter().any(|db| db.id == id) => {
                self.open_database(&id, window, cx)
            }
            Open::HostFiles(id) if self.library.hosts().iter().any(|h| h.id == id) => {
                self.open_host_files(&id, window, cx)
            }
            // Pages of the library window, which shows them itself; a fixture library has none of them.
            Open::Sync | Open::Aws | Open::Cloud | Open::Tunnels | Open::LibraryFiles => {}
            Open::Activity => crate::settings::open(cx),
            // Hosts, keys, Groups and databases are edited in the library window, which sends one here only when its library
            // cannot be edited.
            _ => self.unavailable(cx),
        }
    }

    fn unavailable(&mut self, cx: &mut Context<Self>) {
        self.notice =
            Some(tr("This item is unavailable. Refresh Connections or unlock the library.").into());
        cx.notify();
    }

    pub(super) fn drain_connections(&self, cx: &mut Context<Self>) {
        if self.pending_connections.is_empty() || matches!(self.library, Library::Loading) {
            return;
        }
        let view = cx.weak_entity();
        let window = self.window_handle;
        cx.defer(move |cx| {
            let _ = window.update(cx, |_, window, cx| {
                let _ = view.update(cx, |this, cx| {
                    if matches!(this.library, Library::Loading) {
                        return;
                    }
                    for action in std::mem::take(&mut this.pending_connections) {
                        this.from_connections(action, window, cx);
                    }
                });
            });
        });
    }
}

impl Workspace {
    pub(crate) fn showing_fixture(&self, action: &Open) -> bool {
        match (self.tab(self.layout.active).map(|tab| &tab.content), action) {
            (Some(super::Content::Database(open)), Open::Database(id)) => open == id,
            (Some(super::Content::Shell(_)), Open::Host(_, false)) => true,
            (Some(super::Content::Tmux(_)), Open::Host(_, true)) => true,
            _ => false,
        }
    }
}
