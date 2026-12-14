//! The editor's layout: the header that names the record, its sections in the order the web interface gives them, and the action bar.
use super::*;

/// A button for one of the record's own actions.
pub(super) fn action(id: &'static str, label: &'static str) -> Button {
    Button::new(id).outline().small().label(label)
}

/// A row of a section's buttons, each as wide as its label.
pub(super) fn actions() -> Div {
    div().flex().flex_wrap().gap(rems(0.5))
}

impl RecordsEditor {
    fn input(&self, state: &Entity<InputState>, index: isize) -> Input {
        ui::field_size(Input::new(state))
            .tab_index(index)
            .disabled(self.saving)
    }

    fn host_sections(&self, body: Stateful<Div>, cx: &mut Context<Self>) -> Stateful<Div> {
        let Fields {
            alias,
            hostname,
            user,
            port,
            key,
        } = &self.fields;
        let saved = match &self.edit {
            Edit::Host(host) => Some(host),
            _ => None,
        };
        let connection = ui::form_section(
            "Connection",
            "Name this host and choose how to reach it. Inherited values follow the selected group.",
            cx,
        );
        let username = self.inheritable(InheritedField::User, "Username", self.input(user, 1), cx);
        let connection = self.group_control(connection, cx).child(
            ui::field_row()
                .child(ui::field("Alias", self.input(alias, 0)))
                .child(self.os_login_username(username, cx)),
        );
        let reach = self.connect_via(
            ui::field("Hostname or IP", self.input(hostname, 2)),
            self.inheritable(InheritedField::Port, "Port", self.input(port, 3), cx),
            cx,
        );
        let mut authentication = ui::form_section(
            "Authentication",
            "Choose how this device signs in to the server.",
            cx,
        )
        .child(self.inheritable(
            InheritedField::Authentication,
            "Authentication",
            ui::field_size(Select::new(key)).disabled(self.saving),
            cx,
        ));
        if self.password_visible(cx) {
            authentication = self.password_controls(authentication, cx);
        }
        // A copy says where its settings came from, and that a password is not copied with them.
        let copied = match &self.edit {
            Edit::Duplicate(source) => Some(
                div().flex_none().text_size(rems(0.75)).text_color(cx.theme().muted_foreground).child(format!(
                    "Copied settings from {}.{}",
                    source.draft.alias,
                    if source.own_auth == lunport_service::desktop_core::AuthKind::Password {
                        " Enter a password again when connecting or save one below."
                    } else {
                        ""
                    }
                )),
            ),
            _ => None,
        };
        let mut body = body
            .children(copied)
            .children(saved.and_then(|host| host.problem.as_deref()).map(|problem| {
                div().flex_none().text_size(rems(0.875)).text_color(cx.theme().danger).child(crate::ai_request::reveal(problem))
            }))
            .children(self.route_status(cx))
            .children(self.route_notice(cx))
            .child(connection.child(reach))
            .child(authentication)
            .child(self.jump_controls(ui::form_box("Advanced SSH settings", cx), cx))
            .children(self.organization(cx));
        if saved.is_some() {
            body = body
                .child(self.identity_box(cx))
                .child(self.connection_check_controls(ui::form_box("Connection check", cx), cx))
                .children(self.manage_box(cx));
        }
        body
    }
}

impl Render for RecordsEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let (ground, danger) = (theme.popover, theme.danger);
        // Whether a saved record has nothing left to save. A record that is not saved yet has no answer.
        let saved = match &self.edit {
            Edit::Host(_) => Some(self.unchanged(cx) && !self.password.pending()),
            Edit::NewHost(_) | Edit::Duplicate(_) => None,
        };
        let title: SharedString = match &self.edit {
            Edit::NewHost(_) => "New host".into(),
            Edit::Duplicate(_) => "Duplicate host".into(),
            Edit::Host(host) => host.draft.alias.clone().into(),
        };
        let close = Button::new("close-editor")
            .ghost()
            .small()
            .icon(ui::icon("close"))
            .tooltip("Close editor")
            .disabled(self.saving)
            .on_click(cx.listener(|this, _, window, cx| this.request_close(window, cx)));
        let header = ui::editor_header(
            "server",
            title,
            match saved {
                None => "Library · Not saved yet",
                Some(true) => "Library · Saved",
                Some(false) => "Library · Unsaved changes",
            },
            Some(close.into_any_element()),
            cx,
        );
        let recovering = self.password.retry.is_some();
        let body = ui::editor_body("record-form").track_scroll(&self.scroll);
        let body = if recovering {
            body.child(self.password_recovery(cx))
        } else {
            self.host_sections(body, cx)
        };
        let mut editor = div()
            .size_full()
            .flex()
            .flex_col()
            .bg(ground)
            .child(header)
            .child(body);
        if let Some(error) = &self.error {
            editor = editor.child(
                div()
                    .flex_none()
                    .px(rems(ui::EDITOR_INSET))
                    .pb(rems(0.75))
                    .text_size(rems(0.75))
                    .text_color(danger)
                    .child(error.clone()),
            );
        }
        // A password change that failed has its own two answers.
        if recovering {
            return editor;
        }
        let state = match (&self.edit, saved) {
            (_, Some(true)) => "Saved to your library",
            (_, Some(false)) => "Unsaved changes",
            _ => "Save this host before connecting.",
        };
        let save = if self.saving {
            "Working…"
        } else {
            match self.edit {
                Edit::NewHost(_) | Edit::Duplicate(_) => "Create host",
                Edit::Host(_) => "Save changes",
            }
        };
        let mut buttons = div()
                    .child(
                        Button::new("cancel-record")
                            .ghost()
                            .child(ui::button_label("Cancel"))
                            .disabled(self.saving)
                            .on_click(
                                cx.listener(|this, _, window, cx| this.request_close(window, cx)),
                            ),
                    )
                    .child(
                        Button::new("save-record")
                            .primary()
                            .child(ui::button_label(save))
                            .disabled(
                                self.saving
                                    || saved == Some(true)
                                    || self.route_blocks_save(cx),
                            )
                            .on_click(cx.listener(|this, _, _, cx| this.submit(false, cx))),
                    );
        if matches!(&self.edit, Edit::NewHost(_)) {
            buttons = buttons.child(
                Button::new("create-and-connect-record")
                    .outline()
                    .child(ui::button_label("Save and connect"))
                    .disabled(self.saving || self.route_blocks_save(cx))
                    .on_click(cx.listener(|this, _, _, cx| this.submit(true, cx))),
            );
        }
        // A terminal opens on the host as it is saved.
        if let Edit::Host(host) = &self.edit {
            let id = host.id.clone();
            buttons = buttons.child(
                Button::new("connect-record")
                    .outline()
                    .child(ui::button_label("Connect"))
                    .disabled(self.saving || saved != Some(true) || !host.ready)
                    .on_click(cx.listener(move |_, _, _, cx| cx.emit(Connect(id.clone())))),
            );
        }
        editor.child(ui::action_bar(state, buttons, cx))
    }
}
