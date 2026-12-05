//! Documents and library navigation backed by this window's Records owner.
use super::records_editor::{
    Closed as EditorClosed, Connect, CreatedConnection, Edit, RecordsEditor, Saved,
};
use super::sql_console::{Closed, ExplorerRequest, SqlConsole};
use super::*;
use lunport_service::desktop_core::{DesktopCore, LibrarySnapshot};
use std::sync::Arc;

impl Workspace {
    pub(crate) fn saving_other_documents(&self, cx: &App) -> bool {
        self.tabs.iter().any(|tab| match &tab.content {
            Content::Sync(_) => false,
            Content::Console(view) => view.read(cx).working(),
            content => content.busy(cx),
        })
    }

    pub(super) fn open_sync(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab) = self
            .tabs
            .iter()
            .find(|tab| matches!(tab.content, Content::Sync(_)))
        {
            self.select(tab.id, window, cx);
            return;
        }
        let Source::Owned { core, .. } = &self.source else {
            return;
        };
        let view = cx.new(|cx| sync::SyncDocument::new(core.clone(), window, cx));
        let id = self.next_id;
        self.next_id += 1;
        self.tabs.push(Tab {
            id,
            name: "Sync".into(),
            content: Content::Sync(view),
        });
        self.select(id, window, cx);
    }

    pub(super) fn refresh_records(&mut self, core: Arc<DesktopCore>, cx: &mut Context<Self>) {
        self.records = None;
        self.library = Library::Loading;
        let read = cx
            .background_executor()
            .spawn(async move { core.snapshot() });
        cx.spawn(async move |workspace, cx| {
            let result = read.await;
            let _ = workspace.update(cx, |this, cx| {
                this.library = match result {
                    Ok(snapshot) => {
                        let catalog = catalog(&snapshot);
                        this.records = Some(snapshot);
                        Library::Ready(catalog)
                    }
                    Err(error) => Library::Unavailable(error),
                };
                this.finish_refresh(cx);
            });
        })
        .detach();
        cx.notify();
    }

    pub(super) fn edit(&mut self, edit: Edit, window: &mut Window, cx: &mut Context<Self>) {
        let Source::Owned { core, runtime } = &self.source else {
            return;
        };
        let Some(snapshot) = &self.records else {
            return;
        };
        let name = match &edit {
            Edit::NewHost(_) => "Add host".into(),
            Edit::Duplicate(_) => "Duplicate host".into(),
            Edit::Host(host) => format!("Edit {}", host.draft.alias),
            Edit::NewKey => "Add SSH key".into(),
            Edit::Key(key) => key.name.clone(),
        };
        let id = self.next_id;
        self.next_id += 1;
        let editor = cx.new(|cx| {
            RecordsEditor::new(core.clone(), runtime.clone(), edit, snapshot, window, cx)
        });
        cx.subscribe_in(&editor, window, move |this, _, _: &Saved, window, cx| {
            this.close(id, window, cx);
            this.refresh(cx);
        })
        .detach();
        cx.subscribe_in(&editor, window, |this, _, host: &Connect, window, cx| {
            this.open_shell(&host.0, window, cx);
        })
        .detach();
        cx.subscribe_in(&editor, window, move |this, _, host: &CreatedConnection, window, cx| {
            this.close(id, window, cx);
            this.from_connections(crate::connections::Open::ConnectCreatedHost(host.0.clone()), window, cx);
        })
        .detach();
        cx.subscribe_in(&editor, window, move |this, _, _: &EditorClosed, window, cx| {
            this.request_close(id, window, cx);
        })
        .detach();
        self.tabs.push(Tab {
            id,
            name,
            content: Content::Editor(editor),
        });
        self.select(id, window, cx);
    }

    pub(super) fn open_console(
        &mut self,
        database_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Source::Owned { core, runtime } = &self.source else {
            return;
        };
        let Some(db) = self
            .library
            .databases()
            .iter()
            .find(|db| db.id == database_id)
        else {
            return;
        };
        if !db.supports_console {
            return;
        }
        let id = self.next_id;
        self.next_id += 1;
        let name = db.name.clone();
        let view = cx.new(|cx| {
            SqlConsole::new(
                core.clone(),
                runtime.clone(),
                db.id.clone(),
                format!("workspace-{id}"),
                window,
                cx,
            )
        });
        self.attach_console(id, name, view, window, cx);
    }

    pub(super) fn attach_console(
        &mut self,
        id: usize,
        name: String,
        view: Entity<SqlConsole>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.subscribe_in(&view, window, move |this, _, _: &Closed, window, cx| {
            this.close(id, window, cx);
        })
        .detach();
        // The consoles share one explorer, which lists every console-capable database: a press on one opens its console here, as
        // the library window does, or shows its tab.
        cx.subscribe_in(&view, window, move |this, _, request: &ExplorerRequest, window, cx| match request {
            ExplorerRequest::Open(database) => {
                #[cfg(debug_assertions)]
                if this.previewing {
                    super::sql_console::preview_database(this, database, window, cx);
                    return;
                }
                this.open_console(database, window, cx);
            }
            ExplorerRequest::Query => this.select(id, window, cx),
            ExplorerRequest::Table { schema, relation } => {
                this.open_console_table(id, schema, relation, window, cx);
            }
        })
        .detach();
        // Another console's explorer draws this console's schema, so a change to it draws the Workspace again.
        cx.observe(&view, |_, _, cx| cx.notify()).detach();
        let shared = self.tabs.iter().find_map(|tab| match &tab.content {
            Content::Console(other) => Some(other.read(cx).shared_explorer()),
            _ => None,
        });
        let workspace = cx.weak_entity();
        view.update(cx, |console, cx| console.join(workspace, shared, cx));
        self.tabs.push(Tab {
            id,
            name,
            content: Content::Console(view),
        });
        self.select(id, window, cx);
    }

    pub(super) fn open_console_table(
        &mut self,
        owner: usize,
        schema: &str,
        relation: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<usize> {
        let Content::Console(view) = &self.tab(owner)?.content else { return None };
        let view = view.clone();
        if let Some(id) = view.read(cx).find_table(schema, relation) {
            self.select(id, window, cx);
            return Some(id);
        }
        let id = self.next_id;
        self.next_id += 1;
        view.update(cx, |console, _| console.add_table(id, schema, relation));
        let after = self.tabs.iter().rposition(|tab| {
            tab.id == owner || matches!(&tab.content, Content::ConsoleTable { owner: source, .. } if *source == owner)
        })?;
        self.tabs.insert(after + 1, Tab {
            id,
            name: super::sql_console::table_label(relation),
            content: Content::ConsoleTable { owner, view },
        });
        self.select(id, window, cx);
        Some(id)
    }

    /// A host or key editor as a tab shows it: as wide as the drawer it opens in from the library window, with its own way to
    /// close.
    pub(super) fn record_document(
        &self,
        view: Entity<RecordsEditor>,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        use gpui_component::ActiveTheme;
        div()
            .size_full()
            .flex()
            .child(
                div()
                    .h_full()
                    .w(gpui::rems(crate::ui::DRAWER_WIDTH))
                    .max_w_full()
                    .border_r_1()
                    .border_color(cx.theme().border)
                    .child(view),
            )
            .into_any_element()
    }
}

pub(crate) fn catalog(snapshot: &LibrarySnapshot) -> backend::Catalog {
    backend::Catalog {
        hosts: snapshot
            .hosts
            .iter()
            .map(|host| Host {
                id: host.id.clone(),
                name: host.draft.alias.clone(),
                address: host.effective_address.clone(),
            })
            .collect(),
        databases: snapshot
            .databases
            .iter()
            .map(|db| Database {
                id: db.id.clone(),
                name: db.name.clone(),
                kind: db.kind.clone(),
                supports_console: db.supports_console,
                environment: Some(db.environment),
                target: db.target.clone(),
                route: db.route.clone(),
            })
            .collect(),
    }
}
