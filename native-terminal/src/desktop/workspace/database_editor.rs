//! Native foreground management of saved database connections.
use super::{Content, Source, Tab, Workspace};
use gpui::{
    App, Context, Entity, EventEmitter, FocusHandle, Focusable, PromptLevel, Window, div,
    prelude::*, px, rgb,
};
use gpui_component::{
    Disableable, Selectable,
    button::{Button, ButtonVariants},
    input::{Input, InputState},
};
use lunport_service::desktop_core::{DesktopCore, database_editor::*};
use std::sync::Arc;
use tokio::runtime::Handle;

mod form;
mod instances;
mod testing;
mod url;
pub(super) use form::smoke::smoke;
use form::{Extras, Form, TYPES, labeled};

struct Saved;
impl EventEmitter<Saved> for DatabaseEditor {}

/// Text a server, Google or a pasted URL supplied, on one line without control characters.
fn shown(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PasswordAction {
    Keep,
    Remember,
    Save,
    Forget,
}

pub(super) struct DatabaseEditor {
    core: Arc<DesktopCore>,
    runtime: Handle,
    original: Option<EditableDatabase>,
    hosts: Vec<(String, String)>,
    form: Option<Form>,
    focus: FocusHandle,
    password: Entity<InputState>,
    status: PasswordState,
    action: PasswordAction,
    busy: bool,
    error: Option<String>,
    url: Option<url::UrlField>,
    test: testing::Test,
    instances: Option<instances::Instances>,
}

impl Focusable for DatabaseEditor {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.form
            .as_ref()
            .map_or_else(|| self.focus.clone(), |f| f.focus_handle(cx))
    }
}

impl DatabaseEditor {
    fn new(
        core: Arc<DesktopCore>,
        runtime: Handle,
        initial: Option<(EditableDatabase, PasswordState)>,
        hosts: Vec<(String, String)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let form = initial
            .as_ref()
            .map(|(row, _)| Form::new(row.database.clone(), true, &hosts, window, cx));
        let status = initial
            .as_ref()
            .map_or(PasswordState::None, |(_, status)| *status);
        let mut editor = Self {
            core,
            runtime,
            original: initial.map(|(db, _)| db),
            form: None,
            hosts,
            focus: cx.focus_handle(),
            password: cx.new(|cx| InputState::new(window, cx).masked(true)),
            status,
            action: PasswordAction::Keep,
            busy: false,
            error: None,
            url: None,
            test: Default::default(),
            instances: None,
        };
        if let Some(form) = form {
            editor.open_form(form, window, cx);
        }
        editor
    }

    /// Show `form` with the helpers its database type has: a connection URL for a PostgreSQL server, and the instance
    /// list for Cloud SQL, which a new database opens at.
    fn open_form(&mut self, form: Form, window: &mut Window, cx: &mut Context<Self>) {
        self.url = (form.draft.kind() == DatabaseKind::Postgres)
            .then(|| url::UrlField::new(0, window, cx));
        self.instances = instances::Instances::new(&form, self.original.is_none(), window, cx);
        self.form = Some(form);
    }

    pub(super) fn saving(&self) -> bool {
        self.busy
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(form) = &self.form else {
            return;
        };
        let draft = match form.read(cx) {
            Ok(draft) => draft,
            Err(error) => {
                self.error = Some(error);
                cx.notify();
                return;
            }
        };
        let change = match self.action {
            PasswordAction::Keep => LoginChange::Keep,
            PasswordAction::Forget => LoginChange::Forget,
            PasswordAction::Save | PasswordAction::Remember => {
                match LoginChange::replace(
                    self.password.read(cx).value().to_string(),
                    self.action == PasswordAction::Save,
                ) {
                    Ok(change) => change,
                    Err(error) => {
                        self.error = Some(error);
                        cx.notify();
                        return;
                    }
                }
            }
        };
        self.busy = true;
        self.error = None;
        let core = self.core.clone();
        let original = self.original.clone();
        let save = cx.background_executor().spawn(async move {
            let saved = core.save_database(original.as_ref(), draft)?;
            let result = core.change_database_login(&saved, change);
            Ok::<_, String>((saved, result))
        });
        cx.spawn(async move |view, cx| {
            let result = save.await;
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                match result {
                    Ok((_, Ok(()))) => cx.emit(Saved),
                    Ok((saved, Err(error))) => {
                        if let Some(form) = &mut this.form {
                            form.draft = saved.database.clone();
                        }
                        this.original = Some(saved);
                        this.error = Some(format!(
                            "The database was saved. The password change failed. {error}"
                        ));
                    }
                    Err(error) => this.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn confirm_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(original) = self.original.clone() else {
            return;
        };
        self.busy = true;
        let answer = window.prompt(PromptLevel::Warning, "Delete this saved database connection?",
            Some("This removes its connection settings and saved sign-in password from the library. The database itself stays on its server or disk."),
            &["Cancel", "Delete connection"], cx);
        let core = self.core.clone();
        cx.spawn_in(window, async move |view, cx| {
            let result = if answer.await.ok() == Some(1) {
                Some(
                    cx.background_executor()
                        .spawn(async move { core.remove_database(&original) })
                        .await,
                )
            } else {
                None
            };
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                match result {
                    Some(Ok(())) => cx.emit(Saved),
                    Some(Err(error)) => this.error = Some(error),
                    None => {}
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

impl Render for DatabaseEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_test(cx);
        let extras = Extras {
            url: self.url_element(cx),
            instances: self.instances_element(cx),
        };
        let test = self.test_controls(cx);
        let mut body = div()
            .id("database-editor")
            .track_focus(&self.focus)
            .size_full()
            .overflow_y_scroll()
            .p_4();
        let Some(form) = &self.form else {
            let mut picker = div()
                .flex()
                .flex_col()
                .gap_2()
                .max_w(px(440.))
                .child(div().text_lg().child("Choose a database type"));
            for (label, kind) in TYPES {
                picker = picker.child(Button::new(label).label(label).on_click(cx.listener(
                    move |this, _, window, cx| {
                        let form = Form::new(new_database(kind), false, &this.hosts, window, cx);
                        form.focus_handle(cx).focus(window);
                        this.open_form(form, window, cx);
                        cx.notify();
                    },
                )));
            }
            return body.child(picker);
        };
        let mut fields = form.render(self.busy, extras).max_w(px(560.));
        if form.draft.server.is_some() {
            let status = match self.status {
                PasswordState::None => "No password is saved.",
                PasswordState::Saved if self.original.as_ref().is_some_and(|db| db.synced) => {
                    "The saved password syncs with this library."
                }
                PasswordState::Saved => "A password is saved in the device keychain.",
                PasswordState::Remembered => "A password is remembered until quit.",
                PasswordState::Stale => "The saved password belongs to an earlier target.",
                PasswordState::Refused => "The server refused the saved password.",
                PasswordState::Conflict => "Resolve the password conflict in Sync.",
                PasswordState::Locked => "Unlock the library to access its saved password.",
            };
            let mut actions = div().flex().flex_wrap().gap_1();
            for (label, action) in [
                ("Keep current", PasswordAction::Keep),
                ("Remember until quit", PasswordAction::Remember),
                ("Save password", PasswordAction::Save),
                ("Forget password", PasswordAction::Forget),
            ] {
                if action == PasswordAction::Forget
                    && (self.original.is_none() || self.status == PasswordState::None)
                {
                    continue;
                }
                actions = actions.child(
                    Button::new(label)
                        .label(label)
                        .selected(self.action == action)
                        .disabled(self.busy)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.action = action;
                            if matches!(action, PasswordAction::Keep | PasswordAction::Forget) {
                                this.password =
                                    cx.new(|cx| InputState::new(window, cx).masked(true));
                            }
                            cx.notify();
                        })),
                );
            }
            fields = fields
                .child(labeled("Sign-in password", actions))
                .child(div().text_sm().child(status));
            if matches!(self.action, PasswordAction::Save | PasswordAction::Remember) {
                fields = fields.child(labeled(
                    "New password",
                    Input::new(&self.password).disabled(self.busy),
                ));
            }
        }
        if let Some(error) = &self.error {
            fields = fields.child(
                div()
                    .text_sm()
                    .text_color(rgb(crate::settings::palette(cx).error))
                    .child(error.clone()),
            );
        }
        let actions = div()
            .flex()
            .gap_2()
            .child(
                Button::new("save-database")
                    .primary()
                    .label(if self.busy {
                        "Working…"
                    } else {
                        "Save connection"
                    })
                    .disabled(self.busy)
                    .on_click(cx.listener(|this, _, _, cx| this.submit(cx))),
            )
            .when(self.original.is_some(), |row| {
                row.child(
                    Button::new("delete-database")
                        .label("Delete connection")
                        .disabled(self.busy)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.confirm_delete(window, cx)),
                        ),
                )
            });
        body = body.child(fields.children(test).child(actions));
        body
    }
}

impl Workspace {
    pub(super) fn edit_database(
        &mut self,
        id: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Source::Owned { core, runtime } = &self.source else {
            return;
        };
        let Some(snapshot) = &self.records else {
            return;
        };
        if snapshot.account_locked {
            return;
        }
        let runtime = runtime.clone();
        let hosts: Vec<_> = snapshot
            .hosts
            .iter()
            .map(|h| (h.id.clone(), h.draft.alias.clone()))
            .collect();
        let id = id.map(str::to_owned);
        let core = core.clone();
        let read = cx.background_executor().spawn(async move {
            let initial = id.map(|id| core.open_database_editor(&id)).transpose()?;
            Ok::<_, String>((core, initial))
        });
        cx.spawn_in(window, async move |workspace, cx| {
            let result = read.await;
            let _ = workspace.update_in(cx, |this, window, cx| match result {
                Ok((core, initial)) => {
                    let name = if initial.is_some() {
                        "Edit database"
                    } else {
                        "Add database"
                    };
                    let view = cx
                        .new(|cx| DatabaseEditor::new(core, runtime, initial, hosts, window, cx));
                    let id = this.next_id;
                    this.next_id += 1;
                    cx.subscribe_in(&view, window, move |workspace, _, _: &Saved, window, cx| {
                        workspace.close(id, window, cx);
                        workspace.refresh(cx);
                    })
                    .detach();
                    this.tabs.push(Tab {
                        id,
                        name: name.into(),
                        content: Content::DatabaseEditor(view),
                    });
                    this.select(id, window, cx);
                }
                Err(error) => {
                    this.notice = Some(error);
                    cx.notify();
                }
            });
        })
        .detach();
    }
}
