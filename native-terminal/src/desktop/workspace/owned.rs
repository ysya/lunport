//! Documents and library navigation backed by this window's Records owner.
use super::records_editor::{
    Closed as EditorClosed, Connect, Edit, ManageIap, RecordsEditor, Saved,
};
use super::render::button;
use super::sql_console::{Closed, SqlConsole};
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

    /// A host's tags under its row, while the list shows tags.
    pub(super) fn host_tags(
        &self,
        row: gpui::Stateful<gpui::Div>,
        host_id: &str,
        cx: &App,
    ) -> gpui::Stateful<gpui::Div> {
        let tags = self
            .records
            .as_ref()
            .and_then(|snapshot| snapshot.hosts.iter().find(|host| host.id == host_id))
            .map(|host| host.details.tags.as_slice())
            .unwrap_or_default();
        row.children(tag_row(tags, cx))
    }

    pub(super) fn host_edit_action(
        &self,
        row: gpui::Div,
        host_id: &str,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        if self.records.is_none() {
            return row;
        }
        let id = host_id.to_owned();
        row.child(button(
            crate::settings::palette(cx),
            SharedString::from(format!("edit-host-{id}")),
            "Edit",
            false,
            cx.listener(move |this, _, window, cx| {
                if let Some(host) = this
                    .records
                    .as_ref()
                    .and_then(|s| s.hosts.iter().find(|h| h.id == id))
                {
                    this.edit(Edit::Host(Box::new(host.clone())), window, cx);
                }
            }),
        ))
    }

    pub(super) fn record_actions(
        &self,
        mut list: gpui::Stateful<gpui::Div>,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let Some(snapshot) = &self.records else {
            return list;
        };
        if snapshot.account_locked {
            let mut lock = div()
                .flex()
                .flex_col()
                .gap_1()
                .px_2()
                .py_2()
                .child("Sign in to edit this library.");
            if self.resuming {
                lock = lock.child("Unlocking…");
            } else {
                lock = lock.child(button(
                    crate::settings::palette(cx),
                    "resume-account",
                    "Unlock editing",
                    false,
                    cx.listener(|this, _, _, cx| this.resume_account(cx)),
                ));
            }
            return list.child(lock);
        }
        let colors = crate::settings::palette(cx);
        list = list.child(
            div()
                .px_2()
                .py_2()
                .text_xs()
                .text_color(rgb(colors.muted))
                .child("Groups"),
        );
        list = self.group_rows(list, snapshot, cx);
        list = list.child(button(
            colors,
            "add-group",
            "Add Group",
            false,
            cx.listener(|this, _, window, cx| this.edit_group(None, None, window, cx)),
        ));
        list = list
            .child(button(
                crate::settings::palette(cx),
                "new-host",
                "Add host",
                false,
                cx.listener(|this, _, window, cx| this.edit(Edit::NewHost, window, cx)),
            ))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(crate::settings::palette(cx).muted))
                    .px_2()
                    .py_2()
                    .child("SSH keys"),
            );
        for key in &snapshot.keys {
            let id = key.id.clone();
            list = list.child(button(
                crate::settings::palette(cx),
                SharedString::from(format!("key-{id}")),
                key.name.clone(),
                false,
                cx.listener(move |this, _, window, cx| {
                    if let Some(key) = this
                        .records
                        .as_ref()
                        .and_then(|s| s.keys.iter().find(|k| k.id == id))
                    {
                        this.edit(Edit::Key(Box::new(key.clone())), window, cx);
                    }
                }),
            ));
        }
        list.child(button(
            crate::settings::palette(cx),
            "generate-key",
            "Add SSH key",
            false,
            cx.listener(|this, _, window, cx| this.edit(Edit::NewKey, window, cx)),
        ))
    }

    fn resume_account(&mut self, cx: &mut Context<Self>) {
        let Source::Owned { core, .. } = &self.source else {
            return;
        };
        if self.resuming {
            return;
        }
        self.resuming = true;
        self.notice = None;
        let core = core.clone();
        let resume = cx
            .background_executor()
            .spawn(async move { core.resume_account() });
        cx.spawn(async move |workspace, cx| {
            let result = resume.await;
            let _ = workspace.update(cx, |this, cx| {
                this.resuming = false;
                this.notice = result.err();
                this.refresh(cx);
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
            Edit::NewHost => "Add host".into(),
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
        cx.subscribe_in(&editor, window, |this, _, request: &ManageIap, window, cx| {
            this.open_cloud_document(Some(&request.0), window, cx);
        }).detach();
        cx.subscribe_in(&editor, window, move |this, _, _: &Saved, window, cx| {
            this.close(id, window, cx);
            this.refresh(cx);
        })
        .detach();
        cx.subscribe_in(&editor, window, |this, _, host: &Connect, window, cx| {
            this.open_shell(&host.0, window, cx);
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
        let name = format!("{} · SQL", db.name);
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
        self.tabs.push(Tab {
            id,
            name,
            content: Content::Console(view),
        });
        self.select(id, window, cx);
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

    pub(super) fn edit_document<V: Render>(
        &self,
        id: usize,
        view: Entity<V>,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        div()
            .flex()
            .flex_col()
            .size_full()
            .child(div().flex().justify_end().px_2().py_1().child(button(
                crate::settings::palette(cx),
                ("close", id),
                "Close",
                false,
                cx.listener(move |this, _, window, cx| this.request_close(id, window, cx)),
            )))
            .child(div().flex_1().min_h_0().child(view))
            .into_any_element()
    }
}

/// The tags of one host as a wrapping row of labels. None when the list hides tags or the host has none.
pub(crate) fn tag_row(tags: &[String], cx: &App) -> Option<gpui::Div> {
    if tags.is_empty() || !crate::settings::show_host_tags(cx) {
        return None;
    }
    let colors = crate::settings::palette(cx);
    Some(
        div()
            .flex()
            .flex_wrap()
            .gap_1()
            .pt_1()
            .children(tags.iter().map(|tag| {
                div()
                    .px_1()
                    .rounded_sm()
                    .border_1()
                    .border_color(rgb(colors.border))
                    .text_xs()
                    .text_color(rgb(colors.muted))
                    .child(tag.clone())
            })),
    )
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
                target: db.target.clone(),
                route: db.route.clone(),
            })
            .collect(),
    }
}
