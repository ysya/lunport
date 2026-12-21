//! Tags, notes, jump hosts and the settings a host leaves to its Group.
use crate::i18n::{message, tr};
use super::*;
use gpui_component::{checkbox::Checkbox, select::SelectEvent};
use lunport_service::desktop_core::{
    AuthKind, HostDetails, InheritedField, InheritedSettings, tags_from_text,
};

const MAX_JUMPS: usize = 5;

#[derive(Clone)]
struct JumpChoice {
    label: SharedString,
    id: String,
}

impl SelectItem for JumpChoice {
    type Value = String;
    fn title(&self) -> SharedString {
        self.label.clone()
    }
    fn value(&self) -> &Self::Value {
        &self.id
    }
}

pub(super) struct DetailFields {
    pub(super) tags: Entity<InputState>,
    pub(super) notes: Entity<InputState>,
    jump: Vec<String>,
    next_jump: Entity<SelectState<Vec<JumpChoice>>>,
    pub(super) inherit: Vec<InheritedField>,
    saved: HostDetails,
    inherited: Option<InheritedSettings>,
    creation_groups: Option<lunport_service::desktop_core::groups::Groups>,
    creation_destination: Option<HostGroupDestination>,
    inheritance_overrides: Vec<(InheritedField, bool)>,
    /// Whether the host can leave settings to a Group or the app defaults.
    inheritable: bool,
    grouped: bool,
    host_id: Option<String>,
    hosts: Vec<(String, String, String)>,
    keys: Vec<(String, String)>,
    _jump: gpui::Subscription,
}

impl DetailFields {
    pub(super) fn new(
        edit: &Edit,
        snapshot: &LibrarySnapshot,
        window: &mut Window,
        cx: &mut Context<RecordsEditor>,
    ) -> Option<Self> {
        // A copy starts from the details of the host it copies, but is a host of its own.
        let (host, own) = match edit {
            Edit::NewHost(_) => (None, false),
            Edit::Host(host) => (Some(host), true),
            Edit::Duplicate(host) => (Some(host), false),
        };
        let saved = host.map(|h| h.details.clone()).unwrap_or_default();
        let hosts = snapshot
            .hosts
            .iter()
            .map(|h| {
                (
                    h.id.clone(),
                    h.draft.alias.clone(),
                    h.effective_address.clone(),
                )
            })
            .collect();
        let next_jump = cx.new(|cx| SelectState::new(Vec::<JumpChoice>::new(), None, window, cx));
        let added = cx.subscribe_in(
            &next_jump,
            window,
            |view, _, event: &SelectEvent<Vec<JumpChoice>>, window, cx| {
                let SelectEvent::Confirm(Some(id)) = event else {
                    return;
                };
                if let Some(details) = &mut view.details {
                    details.add_jump(id.clone(), window, cx);
                }
                cx.notify();
            },
        );
        let notes = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .rows(3)
                .default_value(saved.notes.clone())
        });
        let details = Self {
            tags: field(&saved.tags.join(", "), window, cx),
            notes,
            jump: saved.jump.clone(),
            next_jump,
            inherit: saved.inherit.clone(),
            inherited: host.and_then(|h| h.inherited.clone()),
            creation_groups: matches!(edit, Edit::NewHost(_)).then(|| snapshot.groups.clone()),
            creation_destination: None,
            inheritance_overrides: Vec::new(),
            inheritable: host.is_some_and(|h| h.group_id.is_some() || !saved.inherit.is_empty()),
            grouped: host.is_some_and(|h| h.group_id.is_some()),
            host_id: host.filter(|_| own).map(|h| h.id.clone()),
            hosts,
            keys: snapshot
                .keys
                .iter()
                .map(|k| (k.id.clone(), k.name.clone()))
                .collect(),
            saved,
            _jump: added,
        };
        details.offer_jumps(window, cx);
        Some(details)
    }

    pub(super) fn creation_destination(&self, group: &GroupView) -> Option<&HostGroupDestination> {
        self.creation_destination
            .as_ref()
            .filter(|destination| destination.group() == group)
    }

    pub(super) fn select_creation_group(&mut self, group: Option<&GroupView>) {
        self.inheritable = group.is_some();
        self.grouped = group.is_some();
        self.creation_destination = group.and_then(|group| {
            self.creation_groups.as_ref()?.host_destination(group)
        });
        self.inherited = self.creation_destination.as_ref()
            .and_then(HostGroupDestination::defaults)
            .cloned();
        self.inherit = self
            .inherited
            .as_ref()
            .map(InheritedSettings::configured_fields)
            .unwrap_or_default();
        if self.grouped {
            for &(field, enabled) in &self.inheritance_overrides {
                self.inherit.retain(|current| *current != field);
                if enabled {
                    self.inherit.push(field);
                }
            }
        }
    }

    fn set_inheritance(&mut self, field: InheritedField, enabled: bool, creating: bool) {
        self.inherit.retain(|current| *current != field);
        if enabled {
            self.inherit.push(field);
        }
        if creating {
            self.inheritance_overrides.retain(|(current, _)| *current != field);
            self.inheritance_overrides.push((field, enabled));
        }
    }

    /// The hosts that can still be added: every other saved host that is not in the list yet.
    fn offer_jumps(&self, window: &mut Window, cx: &mut Context<RecordsEditor>) {
        let choices: Vec<_> = self
            .hosts
            .iter()
            .filter(|(id, ..)| Some(id) != self.host_id.as_ref() && !self.jump.contains(id))
            .map(|(id, alias, address)| JumpChoice {
                label: if alias == address {
                    alias.clone().into()
                } else {
                    format!("{alias} · {address}").into()
                },
                id: id.clone(),
            })
            .collect();
        self.next_jump.update(cx, |select, cx| {
            select.set_items(choices, window, cx);
            select.set_selected_index(None, window, cx);
        });
    }

    pub(super) fn add_jump(
        &mut self,
        id: String,
        window: &mut Window,
        cx: &mut Context<RecordsEditor>,
    ) {
        if self.jump.len() < MAX_JUMPS && !self.jump.contains(&id) {
            self.jump.push(id);
        }
        self.offer_jumps(window, cx);
    }

    pub(super) fn has_jumps(&self) -> bool {
        if self.inherits(InheritedField::Jump) {
            self.inherited.as_ref().is_some_and(|settings| !settings.jump.is_empty())
        } else {
            !self.jump.is_empty()
        }
    }

    pub(super) fn inherited_port(&self) -> Option<u16> {
        self.inherited.as_ref().map(|settings| settings.port)
    }

    pub(super) fn inherits(&self, field: InheritedField) -> bool {
        self.inherit.contains(&field)
    }

    /// The Group's authentication while the draft leaves authentication to it.
    pub(super) fn group_auth(&self) -> Option<Option<AuthKind>> {
        self.inherits(InheritedField::Authentication)
            .then(|| self.inherited.as_ref().map(|settings| settings.auth))
    }

    pub(super) fn read(&self, cx: &App) -> HostDetails {
        HostDetails {
            tags: tags_from_text(&self.tags.read(cx).value()),
            notes: self.notes.read(cx).value().to_string(),
            jump: self.jump.clone(),
            inherit: self.inherit.clone(),
        }
    }

    pub(super) fn unchanged(&self, cx: &App) -> bool {
        self.read(cx) == self.saved
    }

    fn alias(&self, id: &str) -> String {
        self.hosts
            .iter()
            .find(|(host, ..)| host == id)
            .map_or_else(
                || message("Missing or conflicting host ({0})", &[&id]),
                |(_, alias, _)| alias.clone(),
            )
    }

    /// What the Group supplies for a setting, as one line.
    fn group_value(&self, field: InheritedField) -> Option<String> {
        let settings = self.inherited.as_ref()?;
        Some(match field {
            InheritedField::User if settings.user.is_empty() => tr("OS username").into(),
            InheritedField::User => settings.user.clone(),
            InheritedField::Port => settings.port.to_string(),
            InheritedField::Authentication => {
                let key = settings
                    .key_id
                    .as_ref()
                    .and_then(|id| self.keys.iter().find(|(key, _)| key == id));
                match key {
                    Some((_, name)) => format!("{} · {name}", settings.auth_label),
                    None => settings.auth_label.clone(),
                }
            }
            _ => return None,
        })
    }
}

impl RecordsEditor {
    /// A setting the host can leave to its Group: the host's own control, or the Group's value in its place, over the choice
    /// between them.
    pub(super) fn inheritable(
        &self,
        field: InheritedField,
        title: &'static str,
        control: impl IntoElement,
        cx: &mut Context<Self>,
    ) -> Div {
        let Some(details) = self.details.as_ref().filter(|d| d.inheritable) else {
            return ui::field(title, control);
        };
        let inherits = details.inherits(field);
        let choice = Checkbox::new(SharedString::from(format!("inherit-{}", field.as_str())))
            .xsmall()
            .label(if details.grouped {
                tr("Use group default")
            } else {
                tr("Use app default")
            })
            .checked(inherits)
            .disabled(self.saving)
            .on_click(cx.listener(move |view, checked: &bool, _, cx| {
                if let Some(details) = &mut view.details {
                    details.set_inheritance(field, *checked, matches!(&view.edit, Edit::NewHost(_)));
                    if field == InheritedField::Port {
                        view.reset_ssm_check();
                    }
                }
                cx.notify();
            }));
        if !inherits {
            return ui::field(title, control).child(choice);
        }
        let column = div()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .child(ui::field_label(title));
        let Some(settings) = &details.inherited else {
            return column
                .child(choice)
                .child(ui::hint(tr("Effective value unavailable"), cx));
        };
        let theme = cx.theme();
        // The Group's value stands where the host's own control would, as a field that cannot be edited.
        let value = div()
            .min_h(rems(2.4))
            .px(rems(0.8))
            .py(rems(0.5))
            .flex()
            .flex_col()
            .justify_center()
            .border_1()
            .border_color(theme.input)
            .rounded(theme.radius)
            .bg(ui::mix(theme.muted, gpui::transparent_black(), 0.35))
            .text_size(rems(0.85))
            .text_color(theme.muted_foreground);
        let value = match field {
            InheritedField::Jump if settings.jump.is_empty() => value.child(tr("None")),
            InheritedField::Jump => {
                settings
                    .jump
                    .iter()
                    .enumerate()
                    .fold(value, |value, (index, id)| {
                        value.child(format!("{}. {}", index + 1, details.alias(id)))
                    })
            }
            _ => value.child(details.group_value(field).unwrap_or_default()),
        };
        column.child(value).child(choice).child(ui::hint(
            message("Source: {0}", &[&settings.source(field).unwrap_or("App default")]),
            cx,
        ))
    }

    /// The jump hosts in order, each removable, and the saved hosts that can still be added.
    pub(super) fn jump_controls(&self, form: Div, cx: &mut Context<Self>) -> Div {
        let Some(details) = &self.details else {
            return form;
        };
        let mut own = div().flex().flex_col().gap(rems(0.5));
        for (index, id) in details.jump.iter().enumerate() {
            own = own.child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(rems(0.875))
                            .child(format!("{}. {}", index + 1, details.alias(id))),
                    )
                    .child(
                        Button::new(("remove-jump-host", index))
                            .outline()
                            .small()
                            .label(tr("Remove"))
                            .disabled(self.saving)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                if let Some(details) = &mut view.details {
                                    if index < details.jump.len() {
                                        details.jump.remove(index);
                                    }
                                    details.offer_jumps(window, cx);
                                }
                                cx.notify();
                            })),
                    ),
            );
        }
        own = own.child(
            ui::field_size(Select::new(&details.next_jump))
                .placeholder(tr("Add jump host…"))
                .disabled(self.saving || details.jump.len() >= MAX_JUMPS),
        );
        form.child(self.inheritable(InheritedField::Jump, tr("Jump hosts (in order)"), own, cx))
    }

    /// Searchable tags and free-form notes.
    pub(super) fn organization(&self, cx: &App) -> Option<Div> {
        let details = self.details.as_ref()?;
        Some(
            ui::form_section(
                tr("Organization"),
                tr("Add searchable tags and notes for this host."),
                cx,
            )
            .child(ui::field(
                tr("Tags"),
                ui::field_size(Input::new(&details.tags)).disabled(self.saving),
            ))
            .child(ui::field(
                tr("Notes"),
                Input::new(&details.notes)
                    .h(rems(4.))
                    .text_size(rems(0.85))
                    .disabled(self.saving),
            )),
        )
    }
}
