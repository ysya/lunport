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
        let Fields::Host {
            alias,
            hostname,
            user,
            port,
            key,
        } = &self.fields
        else {
            return body;
        };
        let theme = cx.theme();
        let (border, muted) = (theme.border, theme.muted);
        let saved = match &self.edit {
            Edit::Host(host) => Some(host),
            _ => None,
        };
        let connection = ui::form_section(
            "Connection",
            "Name this host and choose how to reach it. Inherited values follow the selected group.",
            cx,
        );
        let connection = self.group_control(connection, cx).child(
            ui::field_row()
                .child(ui::field("Alias", self.input(alias, 0)))
                .child(self.inheritable(
                    InheritedField::User,
                    "Username",
                    self.input(user, 1),
                    cx,
                )),
        );
        let mut route = div()
            .flex()
            .items_start()
            .justify_between()
            .gap(rems(0.75))
            .child(
                div()
                    .min_w_0()
                    .child(ui::field_label("Connect via"))
                    .child(
                        ui::hint(
                            if saved.is_some_and(|host| host.iap_route) {
                                "This host is reached through its Google Cloud IAP route."
                            } else {
                                "The hostname or IP address this host is dialed at."
                            },
                            cx,
                        )
                        .mt(rems(0.25)),
                    ),
            );
        if let Some(host) = saved {
            let id = host.id.clone();
            route = route.child(
                action("manage-host-iap", "Manage IAP route")
                    .disabled(self.saving)
                    .on_click(cx.listener(move |_, _, _, cx| cx.emit(ManageIap(id.clone())))),
            );
        }
        let reach = div()
            .flex()
            .flex_col()
            .gap(rems(1.))
            .p(rems(1.))
            .border_1()
            .border_color(border)
            .rounded(rems(0.5))
            .bg(ui::mix(muted, gpui::transparent_black(), 0.2))
            .child(route)
            .child(
                div()
                    .grid()
                    .grid_cols(3)
                    .gap(rems(1.))
                    .child(ui::field("Hostname or IP", self.input(hostname, 2)).col_span(2))
                    .child(self.inheritable(
                        InheritedField::Port,
                        "Port",
                        self.input(port, 3),
                        cx,
                    )),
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
            .child(connection.child(reach))
            .child(authentication)
            .child(self.jump_controls(ui::form_box("Advanced SSH settings", cx), cx))
            .children(self.organization(cx));
        if saved.is_some() {
            body = body
                .child(self.identity_box(cx))
                .child(self.connection_check_controls(ui::form_box("Connection check", cx), cx))
                .child(self.manage_box(cx));
        }
        body
    }

    fn key_sections(&self, body: Stateful<Div>, cx: &mut Context<Self>) -> Stateful<Div> {
        let Fields::Key(name) = &self.fields else {
            return body;
        };
        let mut section = ui::form_section(
            "Key",
            if matches!(self.edit, Edit::NewKey) {
                "Generate a key on this device, or import an OpenSSH private key from a file."
            } else {
                "The name this key is listed and chosen by."
            },
            cx,
        )
        .child(ui::field("Key name", self.input(name, 0)));
        if let Edit::Key(key) = &self.edit {
            section = section.child(ui::field(
                "Fingerprint",
                div()
                    .font_family(ui::mono(cx))
                    .text_size(rems(0.75))
                    .child(format!("{}  {}", key.kind, key.fingerprint)),
            ));
        }
        if let Some(options) = &self.key_options {
            section = options.render(section, self.saving);
        }
        let body = body.child(self.key_actions(section, cx));
        if matches!(self.edit, Edit::Key(_)) {
            body.children(self.deployment_box(cx))
                .child(self.manage_box(cx))
        } else {
            body
        }
    }
}

impl Render for RecordsEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let (ground, danger) = (theme.popover, theme.danger);
        // Whether a saved record has nothing left to save. A record that is not saved yet has no answer.
        let saved = match &self.edit {
            Edit::Host(_) | Edit::Key(_) => Some(self.unchanged(cx) && !self.password.pending()),
            Edit::NewHost | Edit::Duplicate(_) | Edit::NewKey => None,
        };
        let (symbol, title): (_, SharedString) = match &self.edit {
            Edit::NewHost => ("server", "New host".into()),
            Edit::Duplicate(_) => ("server", "Duplicate host".into()),
            Edit::Host(host) => ("server", host.draft.alias.clone().into()),
            Edit::NewKey => ("key-round", "New key".into()),
            Edit::Key(key) => ("key-round", key.name.clone().into()),
        };
        let close = Button::new("close-editor")
            .ghost()
            .small()
            .icon(ui::icon("close"))
            .tooltip("Close editor")
            .disabled(self.saving)
            .on_click(cx.listener(|this, _, window, cx| this.request_close(window, cx)));
        let header = ui::editor_header(
            symbol,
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
        } else if matches!(self.fields, Fields::Host { .. }) {
            self.host_sections(body, cx)
        } else {
            self.key_sections(body, cx)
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
            (Edit::NewKey, _) => "Not saved yet",
            _ => "Save this host before connecting.",
        };
        let save = if self.saving {
            "Working…"
        } else {
            match self.edit {
                Edit::NewHost | Edit::Duplicate(_) => "Create host",
                Edit::NewKey => "Generate key",
                Edit::Host(_) | Edit::Key(_) => "Save changes",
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
                            .disabled(self.saving || saved == Some(true))
                            .on_click(cx.listener(|this, _, _, cx| this.submit(cx))),
                    );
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
