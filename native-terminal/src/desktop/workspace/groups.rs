//! The editor works from the library snapshot the person opened.
use super::{
    Content, Source, Tab, Workspace,
    choices::{Choices, choices},
    render::button,
};
use gpui::{
    App, Context, Entity, EventEmitter, FocusHandle, Focusable, Global, PromptLevel, SharedString,
    Window, div, prelude::*, px, rgb,
};
use gpui_component::{
    Disableable,
    button::Button,
    input::{Input, InputState},
    select::Select,
};
use lunport_service::desktop_core::{DesktopCore, LibrarySnapshot, groups::*};
use std::sync::Arc;

struct Saved;
pub(super) struct GroupEditor {
    owner: Arc<DesktopCore>,
    reviewed: Groups,
    original: Option<GroupView>,
    scope: HostScope,
    name: Entity<InputState>,
    parent: Choices<Option<String>>,
    user: Entity<InputState>,
    port: Entity<InputState>,
    keepalive: Entity<InputState>,
    missed: Entity<InputState>,
    timeout: Entity<InputState>,
    auth: Choices<Option<GroupAuthentication>>,
    jumps: Option<Vec<String>>,
    next_jump: Choices<Option<String>>,
    host_names: Vec<(String, String)>,
    pub(super) busy: bool,
    error: Option<String>,
}
impl EventEmitter<Saved> for GroupEditor {}
impl Focusable for GroupEditor {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.name.focus_handle(cx)
    }
}

fn row(title: &'static str, control: impl IntoElement) -> gpui::Div {
    div().flex().flex_col().gap_1().child(title).child(control)
}

impl GroupEditor {
    fn new(
        owner: Arc<DesktopCore>,
        snapshot: &LibrarySnapshot,
        original: Option<GroupView>,
        scope: HostScope,
        parent: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let draft = original.as_ref().map_or_else(
            || GroupPayload {
                parent_id: parent.map(str::to_owned),
                ..new_group()
            },
            |g| g.group.payload.clone(),
        );
        let mut parents = vec![("Top level".to_string(), None)];
        parents.extend(
            snapshot
                .groups
                .entries
                .iter()
                .filter(|g| {
                    g.group.scope == scope
                        && g.group_error.is_none()
                        && original.as_ref().is_none_or(|o| o.group.id != g.group.id)
                })
                .map(|g| (g.group.payload.name.clone(), Some(g.group.id.clone()))),
        );
        if let Some(id) = &draft.parent_id
            && !parents.iter().any(|(_, v)| v.as_ref() == Some(id))
        {
            parents.push((format!("Unavailable parent ({id})"), Some(id.clone())));
        }
        let parent = choices(parents, Some(&draft.parent_id), window, cx);
        let mut auths = vec![("Inherit authentication".into(), None)];
        for (label, auth) in [
            ("Password", AuthKind::Password),
            ("Keyboard-interactive", AuthKind::Interactive),
        ] {
            auths.push((
                label.into(),
                Some(GroupAuthentication { auth, key_id: None }),
            ));
        }
        auths.extend(snapshot.keys.iter().filter(|k| k.available).map(|k| {
            (
                format!("SSH key · {}", k.name),
                Some(GroupAuthentication {
                    auth: AuthKind::Key,
                    key_id: Some(k.id.clone()),
                }),
            )
        }));
        let defaults = draft.defaults;
        if !auths.iter().any(|(_, a)| a == &defaults.authentication) {
            auths.push((
                "Keep saved authentication".into(),
                defaults.authentication.clone(),
            ));
        }
        let auth = choices(auths, Some(&defaults.authentication), window, cx);
        let host_names: Vec<_> = snapshot
            .hosts
            .iter()
            .map(|h| (h.id.clone(), h.draft.alias.clone()))
            .collect();
        let mut jump_options = vec![("Choose a jump host".to_owned(), None)];
        jump_options.extend(
            host_names
                .iter()
                .map(|(id, name)| (name.clone(), Some(id.clone()))),
        );
        let next_jump = choices(jump_options, Some(&None), window, cx);
        let mut input =
            |value: String| cx.new(|cx| InputState::new(window, cx).default_value(value));
        Self {
            owner,
            reviewed: snapshot.groups.clone(),
            original,
            scope,
            name: input(draft.name),
            user: input(defaults.user.unwrap_or_default()),
            port: input(defaults.port.map(|v| v.to_string()).unwrap_or_default()),
            keepalive: input(
                defaults
                    .keepalive_secs
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
            ),
            missed: input(
                defaults
                    .keepalive_max_missed
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
            ),
            timeout: input(
                defaults
                    .connect_timeout_secs
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
            ),
            parent,
            auth,
            jumps: defaults.jump,
            next_jump,
            host_names,
            busy: false,
            error: None,
        }
    }

    fn draft(&self, cx: &App) -> Result<GroupPayload, String> {
        fn number<T: std::str::FromStr>(
            field: &Entity<InputState>,
            label: &str,
            cx: &App,
        ) -> Result<Option<T>, String> {
            let raw = field.read(cx).value();
            let value = raw.trim();
            if value.is_empty() {
                Ok(None)
            } else {
                value
                    .parse()
                    .map(Some)
                    .map_err(|_| format!("Enter a valid {label}."))
            }
        }
        let mut draft = new_group();
        draft.name = self.name.read(cx).value().trim().to_owned();
        if draft.name.is_empty() {
            return Err("Enter a Group name.".into());
        }
        draft.parent_id = self
            .parent
            .read(cx)
            .selected_value()
            .cloned()
            .ok_or("Choose a parent Group.")?;
        let user = self.user.read(cx).value().trim().to_owned();
        draft.defaults = GroupDefaults {
            user: (!user.is_empty()).then_some(user),
            port: number(&self.port, "port", cx)?,
            authentication: self
                .auth
                .read(cx)
                .selected_value()
                .cloned()
                .ok_or("Choose the Group authentication.")?,
            jump: self.jumps.clone(),
            keepalive_secs: number(&self.keepalive, "keepalive interval", cx)?,
            keepalive_max_missed: number(&self.missed, "missed keepalive count", cx)?,
            connect_timeout_secs: number(&self.timeout, "connection timeout", cx)?,
        };
        Ok(draft)
    }

    fn submit(&mut self, delete: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let entry = self.original.clone();
        let (draft, title, detail, ok) = if delete {
            let Some(group) = entry.as_ref() else {
                return;
            };
            let (count, hosts) = self.reviewed.subtree_size(group);
            (
                None,
                "Delete this Group subtree?",
                format!(
                    "Remove {count} Groups including {}. The {hosts} hosts in this subtree keep their effective connection settings.",
                    group.group.payload.name
                ),
                "Delete Groups",
            )
        } else {
            let draft = match self.draft(cx) {
                Ok(d) => d,
                Err(e) => {
                    self.error = Some(e);
                    cx.notify();
                    return;
                }
            };
            let detail = match &entry {
                Some(group) => {
                    let (_, hosts) = self.reviewed.subtree_size(group);
                    format!(
                        "Save {}. Changes to inherited defaults can affect {hosts} hosts in this subtree.",
                        draft.name
                    )
                }
                None => format!(
                    "Create {}. Enabling Groups upgrades older libraries. Other devices need a version of Lunport that supports Groups.",
                    draft.name
                ),
            };
            (Some(draft), "Save Group settings?", detail, "Save Group")
        };
        let detail = if matches!(self.scope, HostScope::Space { .. }) {
            format!("{detail} This Group syncs to your other devices.")
        } else {
            detail
        };
        let prompt = window.prompt(
            PromptLevel::Warning,
            title,
            Some(&detail),
            &["Cancel", ok],
            cx,
        );
        let owner = self.owner.clone();
        let scope = self.scope.clone();
        let reviewed = self.reviewed.clone();
        self.busy = true;
        self.error = None;
        cx.spawn(async move |view, cx| {
            let result = if prompt.await.ok() == Some(1) {
                Some(
                    cx.background_executor()
                        .spawn(async move {
                            if let Some(draft) = draft {
                                owner.save_group(entry.as_ref(), &scope, &draft, true)
                            } else {
                                owner.remove_group(&entry.ok_or("Missing Group")?, &reviewed)
                            }
                        })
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

impl Render for GroupEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut form = div()
            .flex()
            .flex_col()
            .gap_3()
            .max_w(px(520.))
            .child(div().text_lg().child(if self.original.is_some() {
                "Edit Group"
            } else {
                "Add Group"
            }))
            .child(row(
                "Group name",
                Input::new(&self.name).disabled(self.busy),
            ))
            .child(row(
                "Parent Group",
                Select::new(&self.parent).disabled(self.busy),
            ))
            .child("Connection defaults")
            .child(row("User", Input::new(&self.user).disabled(self.busy)))
            .child(row("Port", Input::new(&self.port).disabled(self.busy)))
            .child(row(
                "Authentication",
                Select::new(&self.auth).disabled(self.busy),
            ))
            .child(row(
                "Keepalive interval (seconds)",
                Input::new(&self.keepalive).disabled(self.busy),
            ))
            .child(row(
                "Maximum missed keepalives",
                Input::new(&self.missed).disabled(self.busy),
            ))
            .child(row(
                "Connection timeout (seconds)",
                Input::new(&self.timeout).disabled(self.busy),
            ));
        let inherited = self.jumps.is_none();
        form = form.child(
            Button::new("group-jump-mode")
                .label(if inherited {
                    "Set jump hosts"
                } else {
                    "Inherit jump hosts"
                })
                .disabled(self.busy)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.jumps = inherited.then(Vec::new);
                    cx.notify();
                })),
        );
        if let Some(jumps) = &self.jumps {
            for (i, id) in jumps.iter().enumerate() {
                let name = self
                    .host_names
                    .iter()
                    .find(|(key, _)| key == id)
                    .map_or(id, |(_, name)| name);
                form = form.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(format!("{} · {name}", i + 1))
                        .child(
                            Button::new(("remove-jump", i))
                                .label("Remove")
                                .disabled(self.busy)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(items) = &mut this.jumps
                                        && i < items.len()
                                    {
                                        items.remove(i);
                                    }
                                    cx.notify();
                                })),
                        ),
                );
            }
            form = form
                .child(row(
                    "Jump host",
                    Select::new(&self.next_jump).disabled(self.busy),
                ))
                .child(
                    Button::new("append-jump")
                        .label("Add jump host")
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(id) =
                                this.next_jump.read(cx).selected_value().cloned().flatten()
                                && let Some(jumps) = &mut this.jumps
                                && !jumps.contains(&id)
                            {
                                jumps.push(id);
                            }
                            cx.notify();
                        })),
                );
        }
        if let Some(error) = &self.error {
            form = form.child(
                div()
                    .text_color(rgb(crate::settings::palette(cx).error))
                    .child(error.clone()),
            );
        }
        form = form.child(
            Button::new("save-group")
                .label("Save Group")
                .disabled(self.busy)
                .on_click(cx.listener(|this, _, window, cx| this.submit(false, window, cx))),
        );
        if self.original.is_some() {
            form = form.child(
                Button::new("delete-group")
                    .label("Delete Group subtree…")
                    .disabled(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.submit(true, window, cx))),
            );
        }
        div()
            .id("group-editor")
            .size_full()
            .p_4()
            .overflow_y_scroll()
            .child(form)
    }
}

/// Present while a change to the Group order is being saved.
struct SavingGroupOrder;
impl Global for SavingGroupOrder {}

impl Workspace {
    /// The Groups in navigation order. Each can trade places with the sibling above or below it.
    pub(super) fn group_rows(
        &self,
        mut list: gpui::Stateful<gpui::Div>,
        snapshot: &LibrarySnapshot,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let colors = crate::settings::palette(cx);
        let groups = &snapshot.groups;
        let movable = !cx.has_global::<SavingGroupOrder>();
        for (depth, group) in groups.ordered() {
            let id = group.group.id.clone();
            let mut row = div()
                .flex()
                .items_center()
                .pl(px(12. * depth.min(6) as f32))
                .child(
                    div().flex_1().min_w_0().overflow_hidden().child(button(
                        colors,
                        SharedString::from(format!("group-{id}")),
                        group.group.payload.name.clone(),
                        false,
                        cx.listener({
                            let id = id.clone();
                            move |this, _, window, cx| this.edit_group(Some(&id), None, window, cx)
                        }),
                    )),
                );
            for (direction, label, key) in [
                (GroupMove::Up, "↑", "up"),
                (GroupMove::Down, "↓", "down"),
            ] {
                if !movable || !groups.can_move(group, direction) {
                    continue;
                }
                let id = id.clone();
                row = row.child(button(
                    colors,
                    SharedString::from(format!("group-{key}-{id}")),
                    label,
                    false,
                    cx.listener(move |this, _, _, cx| {
                        this.reorder_groups(Some((id.clone(), direction)), cx)
                    }),
                ));
            }
            list = list.child(row);
        }
        if movable && groups.custom_order() && !groups.order_paused() {
            list = list.child(button(
                colors,
                "sort-groups-by-name",
                "Sort groups by name",
                false,
                cx.listener(|this, _, _, cx| this.reorder_groups(None, cx)),
            ));
        }
        list
    }

    /// Move one Group among its siblings, or drop the saved order when no Group is named.
    fn reorder_groups(&mut self, change: Option<(String, GroupMove)>, cx: &mut Context<Self>) {
        let (Source::Owned { core, .. }, Some(snapshot)) = (&self.source, &self.records) else {
            return;
        };
        if snapshot.account_locked || cx.has_global::<SavingGroupOrder>() {
            return;
        }
        let reviewed = snapshot.groups.clone();
        let core = core.clone();
        cx.set_global(SavingGroupOrder);
        self.notice = None;
        let save = cx.background_executor().spawn(async move {
            match change {
                Some((id, direction)) => {
                    let group = reviewed
                        .entries
                        .iter()
                        .find(|g| g.group.id == id)
                        .ok_or("This Group is no longer in the library.")?;
                    core.move_group(&reviewed, group, direction)
                }
                None => core.sort_groups_by_name(&reviewed),
            }
        });
        cx.spawn(async move |workspace, cx| {
            let result = save.await;
            let _ = workspace.update(cx, |this, cx| {
                cx.remove_global::<SavingGroupOrder>();
                this.notice = result.err();
                this.refresh(cx);
            });
        })
        .detach();
        cx.notify();
    }

    pub(super) fn edit_group(
        &mut self,
        id: Option<&str>,
        parent: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (Source::Owned { core, .. }, Some(snapshot)) = (&self.source, &self.records) else {
            return;
        };
        if snapshot.account_locked {
            return;
        }
        let group = match id {
            Some(id) => match snapshot.groups.entries.iter().find(|g| g.group.id == id) {
                Some(g) => Some(g.clone()),
                None => return,
            },
            None => None,
        };
        let Some(scope) = group
            .as_ref()
            .map(|g| g.group.scope.clone())
            .or_else(|| snapshot.groups.creation_scope.clone())
        else {
            self.notice = Some("The current library is unavailable.".into());
            cx.notify();
            return;
        };
        let title = group
            .as_ref()
            .map_or_else(|| "Add Group".into(), |g| g.group.payload.name.clone());
        let view = cx.new(|cx| GroupEditor::new(core.clone(), snapshot, group, scope, parent, window, cx));
        let id = self.next_id;
        self.next_id += 1;
        cx.subscribe_in(&view, window, move |this, _, _: &Saved, window, cx| {
            this.close(id, window, cx);
            this.refresh(cx);
        })
        .detach();
        self.tabs.push(Tab {
            id,
            name: title,
            content: Content::Group(view),
        });
        self.select(id, window, cx);
    }
}
