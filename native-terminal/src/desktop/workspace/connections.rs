//! Apply launcher requests only after this window has read the current catalog.
use super::{Library, Workspace, records_editor::Edit};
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
                self.notice = Some("Wait for the workspace to finish loading.".into());
                cx.notify();
            }
            return;
        }
        if matches!(self.library, Library::Loading) {
            if self.pending_connections.len() < 32 {
                self.pending_connections.push_back(action);
            } else {
                self.notice = Some("Wait for the workspace to finish loading.".into());
                cx.notify();
            }
            return;
        }
        let editable = self.records.as_ref().is_some_and(|s| !s.account_locked);
        match action {
            Open::Host(id, tmux) if self.library.hosts().iter().any(|h| h.id == id) => {
                if tmux {
                    self.open_tmux(&id, window, cx);
                } else {
                    self.open_shell(&id, window, cx);
                }
            }
            Open::ConnectReadyHost(id) => {
                let host = self.records.as_ref()
                    .filter(|snapshot| !snapshot.account_locked)
                    .and_then(|snapshot| snapshot.hosts.iter().find(|host| host.id == id));
                match host {
                    Some(host) if host.ready => self.open_shell(&id, window, cx),
                    Some(host) => {
                        self.notice = Some(format!(
                            "{} · {}. Open this host's connection details in Connections.",
                            host.draft.alias, host.readiness,
                        ));
                        cx.notify();
                    }
                    None => {
                        self.notice = Some(
                            "The new host could not be loaded. Check the host in Connections.".into(),
                        );
                        cx.notify();
                    }
                }
            }
            Open::Database(id) if self.library.databases().iter().any(|db| db.id == id) => {
                self.open_database(&id, window, cx)
            }
            Open::NewHost if editable => self.edit(Edit::NewHost(None), window, cx),
            Open::NewHostInGroup(id) if editable => self.edit(Edit::NewHost(Some(id)), window, cx),
            Open::NewGroup(parent) if editable => self.edit_group(None, parent.as_deref(), window, cx),
            Open::EditGroup(id) if editable => self.edit_group(Some(&id), None, window, cx),
            Open::LibraryFiles => self.open_library_files(window, cx),
            Open::ExportLibrary | Open::SavedWorkspaces
                if matches!(self.source, super::Source::Owned { .. }) =>
            {
                crate::connections::open_in_library(action, cx);
            }
            Open::HostFiles(id) if self.library.hosts().iter().any(|h| h.id == id) => {
                self.open_host_files(&id, window, cx)
            }
            Open::NewDatabase if editable => self.edit_database(None, window, cx),
            Open::EditHost(id) if editable => {
                if let Some(host) = self
                    .records
                    .as_ref()
                    .and_then(|s| s.hosts.iter().find(|h| h.id == id))
                    .cloned()
                {
                    self.edit(Edit::Host(Box::new(host)), window, cx);
                } else {
                    self.unavailable(cx);
                }
            }
            Open::DuplicateHost(id) if editable => {
                if let Some(host) = self
                    .records
                    .as_ref()
                    .and_then(|s| s.hosts.iter().find(|h| h.id == id))
                    .cloned()
                {
                    self.edit(Edit::Duplicate(Box::new(host)), window, cx);
                } else {
                    self.unavailable(cx);
                }
            }
            Open::EditDatabase(id)
                if editable && self.library.databases().iter().any(|db| db.id == id) =>
            {
                self.edit_database(Some(&id), window, cx)
            }
            Open::Key(id) if editable => {
                if let Some(key) = self
                    .records
                    .as_ref()
                    .and_then(|s| s.keys.iter().find(|k| k.id == id))
                    .cloned()
                {
                    self.edit(Edit::Key(Box::new(key)), window, cx);
                } else {
                    self.unavailable(cx);
                }
            }
            Open::NewKey if editable => self.edit(Edit::NewKey, window, cx),
            Open::Sync => self.open_sync(window, cx),
            Open::Cloud => self.open_cloud(window, cx),
            Open::Tunnels => self.open_tunnels(window, cx),
            Open::Activity => crate::settings::open(cx),
            Open::DatabasePorts => self.open_database_ports(window, cx),
            _ => self.unavailable(cx),
        }
    }

    fn unavailable(&mut self, cx: &mut Context<Self>) {
        self.notice =
            Some("This item is unavailable. Refresh Connections or unlock the library.".into());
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
