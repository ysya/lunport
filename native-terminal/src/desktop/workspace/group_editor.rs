//! The Group editor: a dialog over the library window, laid out as the web interface lays out its own. It works from the
//! library snapshot the person opened, and a save checks that snapshot is still the saved one.
use crate::i18n::{message, tr};
use super::{
    Closed, Saved,
    choices::{Choices, choices},
};
use crate::ui;
use gpui::{
    AnyElement, App, Context, Div, Entity, EventEmitter, FocusHandle, Focusable, FontWeight, SharedString, Subscription,
    Window, div, prelude::*, rems,
};
use gpui_component::{
    ActiveTheme, Disableable, IndexPath, Sizable,
    button::{Button, ButtonVariants},
    checkbox::Checkbox,
    input::{Input, InputEvent, InputState},
    select::{Select, SelectEvent, SelectState},
};
use lunport_service::desktop_core::{DesktopCore, LibrarySnapshot, groups::*};
use std::sync::Arc;

/// The web interface's own defaults, which a host falls back to when no Group in its chain sets a field.
const DEFAULT_PORT: u16 = 22;
const DEFAULT_KEEPALIVE: u32 = 30;
const DEFAULT_MISSED: u32 = 3;
const DEFAULT_TIMEOUT: u32 = 15;
/// The most jump hosts a route may have.
const MAX_JUMPS: usize = 5;

/// A question the editor asks over itself before it goes on.
#[derive(Clone, Copy, PartialEq)]
enum Confirm {
    /// The first Group upgrades the saved format.
    Upgrade,
    /// Deleting the Group and the Groups inside it.
    Delete,
}

/// What the fields hold. Closing the editor asks first once they differ from what they held when it opened.
#[derive(Clone, Default, PartialEq)]
struct Entered {
    name: String,
    parent: Option<String>,
    user: String,
    os_user: bool,
    /// The port, the keepalive interval, the missed keepalives and the connect timeout, as typed.
    numbers: [String; 4],
    auth: Option<AuthKind>,
    key: Option<String>,
    jumps: Option<Vec<String>>,
}

/// The parts of the editor that open and close.
#[derive(Clone, Copy, PartialEq)]
enum Part {
    Connection,
    Advanced,
    Effective,
    Manage,
}

pub(crate) struct GroupEditor {
    owner: Arc<DesktopCore>,
    reviewed: Groups,
    original: Option<GroupView>,
    /// What the editor started from, which tells whether anything changed.
    baseline: GroupPayload,
    /// What the fields held when the editor opened.
    opened: Entered,
    scope: HostScope,
    name: Entity<InputState>,
    parent: Choices<Option<String>>,
    user: Entity<InputState>,
    os_user: bool,
    port: Entity<InputState>,
    keepalive: Entity<InputState>,
    missed: Entity<InputState>,
    timeout: Entity<InputState>,
    auth: Choices<Option<AuthKind>>,
    key: Choices<Option<String>>,
    jump_mode: Choices<bool>,
    jumps: Option<Vec<String>>,
    next_jump: Choices<Option<String>>,
    host_names: Vec<(String, String)>,
    open: Vec<Part>,
    confirm: Option<Confirm>,
    /// The parent and OS-username choice the placeholders were last written for.
    hinted: Option<(Option<String>, bool)>,
    busy: bool,
    error: Option<String>,
    _events: Vec<Subscription>,
}
impl EventEmitter<Saved> for GroupEditor {}
impl EventEmitter<Closed> for GroupEditor {}
impl Focusable for GroupEditor {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.name.focus_handle(cx)
    }
}

/// The Groups from `id` up to the top of the library, nearest first. A chain that loops ends where it would repeat.
fn ancestors<'a>(groups: &'a Groups, mut id: Option<&'a str>) -> Vec<&'a GroupView> {
    let mut chain: Vec<&GroupView> = Vec::new();
    while let Some(current) = id {
        let Some(group) = groups.entries.iter().find(|g| g.group.id == current) else {
            break;
        };
        if chain.iter().any(|seen| seen.group.id == group.group.id) {
            break;
        }
        chain.push(group);
        id = group.group.payload.parent_id.as_deref();
    }
    chain
}

/// A Group's name after the names of the Groups it is in.
pub(super) fn path(groups: &Groups, id: &str) -> String {
    let mut names: Vec<&str> = ancestors(groups, Some(id))
        .iter()
        .map(|g| g.group.payload.name.as_str())
        .collect();
    names.reverse();
    names.join(" / ")
}

fn number<T: std::str::FromStr + PartialOrd + std::fmt::Display>(
    field: &Entity<InputState>,
    label: &str,
    range: (T, T),
    cx: &App,
) -> Result<Option<T>, String> {
    let raw = field.read(cx).value();
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let problem = || message("{0} must be a whole number between {1} and {2}.", &[&label, &range.0, &range.1]);
    let parsed: T = value.parse().map_err(|_| problem())?;
    if parsed < range.0 || parsed > range.1 {
        return Err(problem());
    }
    Ok(Some(parsed))
}

impl GroupEditor {
    pub(crate) fn new(
        owner: Arc<DesktopCore>,
        snapshot: &LibrarySnapshot,
        original: Option<GroupView>,
        scope: HostScope,
        parent: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let groups = &snapshot.groups;
        let baseline = original.as_ref().map_or_else(
            || GroupPayload {
                parent_id: parent.map(str::to_owned),
                ..new_group()
            },
            |g| g.group.payload.clone(),
        );
        let own = original.as_ref().map(|g| g.group.id.as_str());
        // A Group can go anywhere in its library but inside itself.
        let mut parents = vec![(tr("Library root").to_string(), None)];
        parents.extend(
            groups
                .entries
                .iter()
                .filter(|g| {
                    g.group.scope == scope
                        && g.group_error.is_none()
                        && own.is_none_or(|own| {
                            !ancestors(groups, Some(&g.group.id))
                                .iter()
                                .any(|a| a.group.id == own)
                        })
                })
                .map(|g| (path(groups, &g.group.id), Some(g.group.id.clone()))),
        );
        if let Some(id) = &baseline.parent_id
            && !parents.iter().any(|(_, v)| v.as_ref() == Some(id))
        {
            parents.push((message("Unavailable parent ({0})", &[&id]), Some(id.clone())));
        }
        let parent = choices(parents, Some(&baseline.parent_id), window, cx);
        let defaults = baseline.defaults.clone();
        let auth = choices(
            [
                (tr("Use parent/app default"), None),
                (tr("Password"), Some(AuthKind::Password)),
                (tr("Keyboard interactive"), Some(AuthKind::Interactive)),
                (tr("SSH key"), Some(AuthKind::Key)),
            ],
            Some(&defaults.authentication.as_ref().map(|a| a.auth)),
            window,
            cx,
        );
        let saved_key = defaults.authentication.as_ref().and_then(|a| a.key_id.clone());
        let mut keys = vec![(tr("Choose a key…").to_string(), None)];
        keys.extend(
            snapshot
                .keys
                .iter()
                .map(|k| (format!("{} · {}", k.name, if k.available { tr("available") } else { tr("unavailable") }), Some(k.id.clone()))),
        );
        if let Some(id) = &saved_key
            && !keys.iter().any(|(_, v)| v.as_ref() == Some(id))
        {
            keys.push((message("Missing key ({0})", &[&id]), Some(id.clone())));
        }
        let key = choices(keys, Some(&saved_key), window, cx);
        let jump_mode = choices(
            [
                (tr("Use parent/app default"), false),
                (tr("Custom route (empty connects directly)"), true),
            ],
            Some(&defaults.jump.is_some()),
            window,
            cx,
        );
        let host_names: Vec<_> = snapshot
            .hosts
            .iter()
            .map(|h| (h.id.clone(), h.draft.alias.clone()))
            .collect();
        let mut jump_options = vec![(tr("Add jump host…").to_owned(), None)];
        jump_options.extend(host_names.iter().map(|(id, name)| (name.clone(), Some(id.clone()))));
        let next_jump = choices(jump_options, Some(&None), window, cx);
        let mut input = |value: String, placeholder: &'static str| {
            cx.new(|cx| InputState::new(window, cx).placeholder(placeholder).default_value(value))
        };
        let text = |value: Option<u32>| value.map(|v| v.to_string()).unwrap_or_default();
        let name = input(baseline.name.clone(), "e.g. Production");
        let user = input(defaults.user.clone().unwrap_or_default(), "");
        let port = input(defaults.port.map(|v| v.to_string()).unwrap_or_default(), "");
        let keepalive = input(text(defaults.keepalive_secs), "");
        let missed = input(text(defaults.keepalive_max_missed), "");
        let timeout = input(text(defaults.connect_timeout_secs), "");
        let mut events = Vec::new();
        for field in [&name, &user, &port, &keepalive, &missed, &timeout] {
            events.push(cx.subscribe_in(field, window, |this, _, event: &InputEvent, window, cx| match event {
                InputEvent::PressEnter { .. } => this.save(false, window, cx),
                _ => cx.notify(),
            }));
        }
        events.push(cx.observe(&parent, |_, _, cx| cx.notify()));
        events.push(cx.observe(&auth, |_, _, cx| cx.notify()));
        events.push(cx.observe(&key, |_, _, cx| cx.notify()));
        events.push(cx.subscribe(&jump_mode, |this: &mut Self, _, event: &SelectEvent<_>, cx| {
            let SelectEvent::Confirm(Some(custom)) = event else {
                return;
            };
            this.jumps = match (custom, this.jumps.take()) {
                (true, Some(jumps)) => Some(jumps),
                (true, None) => Some(Vec::new()),
                (false, _) => None,
            };
            cx.notify();
        }));
        events.push(cx.subscribe_in(&next_jump, window, |this, state, event: &SelectEvent<_>, window, cx| {
            let SelectEvent::Confirm(Some(Some(id))) = event else {
                return;
            };
            if let Some(jumps) = &mut this.jumps
                && jumps.len() < MAX_JUMPS
                && !jumps.contains(id)
            {
                jumps.push(id.clone());
            }
            state.update(cx, |state: &mut SelectState<_>, cx| {
                state.set_selected_index(Some(IndexPath::new(0)), window, cx)
            });
            cx.notify();
        }));
        let editing = original.is_some();
        let mut open = Vec::new();
        if editing && [defaults.port.is_some(), defaults.user.is_some(), defaults.authentication.is_some()].contains(&true) {
            open.push(Part::Connection);
        }
        if editing
            && [
                defaults.jump.is_some(),
                defaults.keepalive_secs.is_some(),
                defaults.keepalive_max_missed.is_some(),
                defaults.connect_timeout_secs.is_some(),
            ]
            .contains(&true)
        {
            open.push(Part::Advanced);
        }
        let mut editor = Self {
            owner,
            reviewed: groups.clone(),
            original,
            os_user: defaults.user.as_deref() == Some(""),
            jumps: defaults.jump.clone(),
            baseline,
            opened: Entered::default(),
            scope,
            name,
            parent,
            user,
            port,
            keepalive,
            missed,
            timeout,
            auth,
            key,
            jump_mode,
            next_jump,
            host_names,
            open,
            confirm: None,
            hinted: None,
            busy: false,
            error: None,
            _events: events,
        };
        editor.opened = editor.entered(cx);
        editor
    }

    fn entered(&self, cx: &App) -> Entered {
        let typed = |field: &Entity<InputState>| field.read(cx).value().to_string();
        Entered {
            name: typed(&self.name),
            parent: self.parent.read(cx).selected_value().cloned().flatten(),
            user: typed(&self.user),
            os_user: self.os_user,
            numbers: [&self.port, &self.keepalive, &self.missed, &self.timeout].map(typed),
            auth: self.auth.read(cx).selected_value().cloned().flatten(),
            key: self.key.read(cx).selected_value().cloned().flatten(),
            jumps: self.jumps.clone(),
        }
    }

    /// Whether closing the editor would lose something the person entered.
    pub(crate) fn edited(&self, cx: &App) -> bool {
        self.entered(cx) != self.opened
    }

    /// Whether the editor is saving or deleting, when it keeps its dialog open.
    pub(crate) fn saving(&self) -> bool {
        self.busy
    }

    /// The Group as the fields describe it, or what is wrong with them.
    fn draft(&self, cx: &App) -> Result<GroupPayload, String> {
        let name = self.name.read(cx).value().trim().to_owned();
        if name.is_empty() || name.chars().count() > 128 || name.chars().any(char::is_control) {
            return Err(tr("Enter a Group name of 1–128 characters without controls.").into());
        }
        let parent_id = self
            .parent
            .read(cx)
            .selected_value()
            .cloned()
            .unwrap_or(None);
        let own = self.original.as_ref().map(|g| g.group.id.as_str());
        if own.is_some() && parent_id.as_deref() == own {
            return Err(tr("A Group cannot parent itself.").into());
        }
        let chain = ancestors(&self.reviewed, parent_id.as_deref());
        if own.is_some_and(|own| chain.iter().any(|g| g.group.id == own)) {
            return Err(tr("A Group cannot move into its own subtree.").into());
        }
        if chain.len() >= 32 {
            return Err(tr("Group ancestry exceeds 32 levels.").into());
        }
        if self.reviewed.entries.iter().any(|g| {
            Some(g.group.id.as_str()) != own
                && g.group.scope == self.scope
                && g.group.payload.parent_id == parent_id
                && g.group.payload.name == name
        }) {
            return Err(tr("A Group with this name already exists under this parent.").into());
        }
        let user = if self.os_user {
            Some(String::new())
        } else {
            let user = self.user.read(cx).value().trim().to_owned();
            if user.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(tr("Username cannot contain spaces or controls.").into());
            }
            (!user.is_empty()).then_some(user)
        };
        let authentication = match self.auth.read(cx).selected_value().cloned().flatten() {
            None => None,
            Some(AuthKind::Key) => {
                let key_id = self.key.read(cx).selected_value().cloned().flatten();
                if key_id.is_none() {
                    return Err(tr("Choose a valid key reference.").into());
                }
                Some(GroupAuthentication { auth: AuthKind::Key, key_id })
            }
            Some(auth) => Some(GroupAuthentication { auth, key_id: None }),
        };
        Ok(GroupPayload {
            schema: self.baseline.schema,
            name,
            parent_id,
            defaults: GroupDefaults {
                user,
                port: number(&self.port, tr("Port"), (1, u16::MAX), cx)?,
                authentication,
                jump: self.jumps.clone(),
                keepalive_secs: number(&self.keepalive, tr("Keepalive interval"), (0, u32::MAX), cx)?,
                keepalive_max_missed: number(&self.missed, tr("Missed keepalives"), (0, u32::MAX), cx)?,
                connect_timeout_secs: number(&self.timeout, tr("Connect timeout"), (1, u32::MAX), cx)?,
            },
        })
    }

    /// Closes the editor, once the person agrees to lose what they entered.
    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if !self.edited(cx) {
            cx.emit(Closed);
            return;
        }
        let question = crate::quit::Question::discard();
        let answer = window.prompt(
            gpui::PromptLevel::Warning,
            question.title,
            question.detail.as_deref(),
            &question.answers,
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await.ok() == Some(1) {
                let _ = this.update(cx, |_, cx| cx.emit(Closed));
            }
        })
        .detach();
    }

    /// Closes the editor, as the dimmed window behind it and Escape ask.
    pub(crate) fn request_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirm.take().is_some() {
            cx.notify();
            return;
        }
        self.close(window, cx);
    }

    /// Saves the Group. A new Group that upgrades the saved format asks first, unless `upgrade` says the person agreed.
    fn save(&mut self, upgrade: bool, _: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let draft = match self.draft(cx) {
            Ok(draft) => draft,
            Err(problem) => {
                self.error = Some(problem);
                cx.notify();
                return;
            }
        };
        if self.original.is_some() && draft == self.baseline {
            return;
        }
        if self.original.is_none() && self.reviewed.creation_upgrades && !upgrade {
            self.confirm = Some(Confirm::Upgrade);
            cx.notify();
            return;
        }
        let (owner, entry, scope) = (self.owner.clone(), self.original.clone(), self.scope.clone());
        self.run(cx, move || owner.save_group(entry.as_ref(), &scope, &draft, upgrade));
    }

    fn delete(&mut self, cx: &mut Context<Self>) {
        let Some(group) = self.original.clone() else {
            return;
        };
        let (owner, reviewed) = (self.owner.clone(), self.reviewed.clone());
        self.run(cx, move || {
            owner
                .remove_group(&group, &reviewed)
                .map_err(|error| message("{0} Refresh the records and review the deletion again.", &[&error]))
        });
    }

    fn run(&mut self, cx: &mut Context<Self>, change: impl FnOnce() -> Result<(), String> + Send + 'static) {
        self.busy = true;
        self.error = None;
        let work = cx.background_executor().spawn(async move { change() });
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                this.confirm = None;
                match result {
                    Ok(()) => cx.emit(Saved),
                    Err(error) => this.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn toggle(&mut self, part: Part, cx: &mut Context<Self>) {
        if let Some(at) = self.open.iter().position(|open| *open == part) {
            self.open.remove(at);
        } else {
            self.open.push(part);
        }
        cx.notify();
    }

    /// What a host in this Group gets for each field it leaves to its Group, and where that comes from.
    fn effective(&self, draft: &GroupPayload) -> Vec<(&'static str, String, String)> {
        let own: Vec<&GroupView> = ancestors(&self.reviewed, draft.parent_id.as_deref());
        let this = draft.name.clone();
        // The draft comes first, then the Groups it is in.
        let pick = |field: fn(&GroupDefaults) -> Option<String>| -> Option<(String, String)> {
            field(&draft.defaults).map(|value| (value, this.clone())).or_else(|| {
                own.iter()
                    .find_map(|g| field(&g.group.payload.defaults).map(|value| (value, g.group.payload.name.clone())))
            })
        };
        let host = |id: &String| {
            self.host_names
                .iter()
                .find(|(key, _)| key == id)
                .map_or_else(|| id.clone(), |(_, name)| name.clone())
        };
        let fields: [(&'static str, Option<(String, String)>, String); 7] = [
            (tr("Port"), pick(|d| d.port.map(|v| v.to_string())), DEFAULT_PORT.to_string()),
            (
                tr("Username"),
                pick(|d| d.user.clone().map(|u| if u.is_empty() { tr("OS username").into() } else { u })),
                tr("OS username").into(),
            ),
            (
                tr("Authentication"),
                pick(|d| {
                    d.authentication.as_ref().map(|a| {
                        let kind = match a.auth {
                            AuthKind::Password => tr("password"),
                            AuthKind::Interactive => tr("interactive"),
                            AuthKind::Key => tr("key"),
                        };
                        match &a.key_id {
                            Some(key) => format!("{kind} · {key}"),
                            None => kind.to_owned(),
                        }
                    })
                }),
                tr("password").into(),
            ),
            (
                tr("Jump hosts"),
                pick(|d| d.jump.as_ref().map(|j| j.join("\u{0}"))).map(|(value, from)| {
                    let names: Vec<String> = value.split('\u{0}').filter(|id| !id.is_empty()).map(|id| host(&id.to_owned())).collect();
                    (if names.is_empty() { tr("None").into() } else { names.join(" → ") }, from)
                }),
                tr("None").into(),
            ),
            (tr("Keepalive interval"), pick(|d| d.keepalive_secs.map(|v| v.to_string())), DEFAULT_KEEPALIVE.to_string()),
            (tr("Missed keepalives"), pick(|d| d.keepalive_max_missed.map(|v| v.to_string())), DEFAULT_MISSED.to_string()),
            (tr("Connect timeout"), pick(|d| d.connect_timeout_secs.map(|v| v.to_string())), DEFAULT_TIMEOUT.to_string()),
        ];
        fields
            .into_iter()
            .map(|(label, found, default)| match found {
                Some((value, from)) => (label, value, from),
                None => (label, default, tr("App default").into()),
            })
            .collect()
    }

    /// What the Groups this one is in give a field it leaves empty, as the field's placeholder.
    fn parent_value(&self, parent: Option<&str>, field: fn(&GroupDefaults) -> Option<String>, fallback: &str) -> SharedString {
        ancestors(&self.reviewed, parent)
            .iter()
            .find_map(|g| field(&g.group.payload.defaults))
            .unwrap_or_else(|| fallback.to_owned())
            .into()
    }

    /// Writes what each empty field would take from the Groups this one is in as its placeholder.
    fn refresh_hints(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let parent = self.parent.read(cx).selected_value().cloned().flatten();
        let key = (parent.clone(), self.os_user);
        if self.hinted.as_ref() == Some(&key) {
            return;
        }
        self.hinted = Some(key);
        let parent = parent.as_deref();
        let user = if self.os_user {
            SharedString::from(tr("OS username"))
        } else {
            self.parent_value(parent, |d| d.user.clone().filter(|u| !u.is_empty()), tr("Use OS username"))
        };
        let hints = [
            (self.user.clone(), user),
            (self.port.clone(), self.parent_value(parent, |d| d.port.map(|v| v.to_string()), &DEFAULT_PORT.to_string())),
            (
                self.keepalive.clone(),
                self.parent_value(parent, |d| d.keepalive_secs.map(|v| v.to_string()), &DEFAULT_KEEPALIVE.to_string()),
            ),
            (
                self.missed.clone(),
                self.parent_value(parent, |d| d.keepalive_max_missed.map(|v| v.to_string()), &DEFAULT_MISSED.to_string()),
            ),
            (
                self.timeout.clone(),
                self.parent_value(parent, |d| d.connect_timeout_secs.map(|v| v.to_string()), &DEFAULT_TIMEOUT.to_string()),
            ),
        ];
        for (field, hint) in hints {
            field.update(cx, |input, cx| input.set_placeholder(hint, window, cx));
        }
    }

    fn input(&self, state: &Entity<InputState>) -> Input {
        ui::field_size(Input::new(state)).disabled(self.busy)
    }

    fn select<T: Clone + PartialEq + 'static>(&self, state: &Choices<T>) -> impl IntoElement {
        ui::field_size(Select::new(state)).disabled(self.busy)
    }

    /// One of the sections that open and close: its symbol, title, what it holds, how many of its fields are set, and
    /// its fields while it is open.
    fn settings_section(
        &self,
        part: Part,
        title: &'static str,
        description: &'static str,
        set: usize,
        content: Div,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme();
        let (muted, muted_foreground, accent) = (theme.muted, theme.muted_foreground, theme.accent);
        let open = self.open.contains(&part);
        let toggle = div()
            .id(SharedString::from(format!("group-section-{title}")))
            .flex()
            .items_center()
            .gap(rems(0.75))
            .p(rems(1.))
            .cursor_pointer()
            .hover(move |row| row.bg(accent))
            .on_click(cx.listener(move |this, _, _, cx| this.toggle(part, cx)))
            .child(ui::icon("sliders-horizontal").size(rems(1.)).text_color(muted_foreground))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(div().text_size(rems(0.85)).font_weight(ui::WEIGHT_550).child(title))
                    .child(
                        div()
                            .mt(rems(0.2))
                            .text_size(rems(0.75))
                            .line_height(gpui::relative(1.45))
                            .text_color(muted_foreground)
                            .child(description),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .rounded(rems(0.3))
                    .px(rems(0.4))
                    .py(rems(0.15))
                    .bg(muted)
                    .text_size(rems(0.65))
                    .text_color(muted_foreground)
                    .child(if set > 0 { message("{0} set", &[&set]) } else { tr("Optional").into() }),
            )
            .child(
                ui::icon(if open { "chevron-up" } else { "chevron-down" })
                    .size(rems(1.))
                    .text_color(muted_foreground),
            );
        div().child(toggle).when(open, |section| {
            section.child(content.flex().flex_col().gap(rems(1.)).px(rems(1.)).pb(rems(1.)))
        })
    }

    /// A line that opens what is under it, as the web interface's disclosure lines do.
    fn disclosure(&self, part: Part, label: &'static str, cx: &mut Context<Self>) -> impl IntoElement {
        let open = self.open.contains(&part);
        let muted = cx.theme().muted_foreground;
        div()
            .id(SharedString::from(format!("group-disclosure-{label}")))
            .flex()
            .items_center()
            .gap(rems(0.4))
            .w_auto()
            .text_size(rems(0.75))
            .text_color(muted)
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| this.toggle(part, cx)))
            .child(label)
            .child(ui::icon(if open { "chevron-up" } else { "chevron-down" }).size(rems(0.875)))
    }

    fn notice(text: impl IntoElement, cx: &App) -> Div {
        let theme = cx.theme();
        div()
            .mt(rems(1.))
            .border_l_2()
            .border_color(theme.primary)
            .rounded(rems(0.25))
            .px(rems(0.8))
            .py(rems(0.65))
            .bg(theme.muted)
            .text_size(rems(0.8))
            .line_height(gpui::relative(1.6))
            .child(text)
    }

    fn body(&self, draft: &Result<GroupPayload, String>, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let theme = cx.theme();
        let (border, muted, muted_foreground, danger) = (theme.border, theme.muted, theme.muted_foreground, theme.danger);
        let mut body = ui::editor_body("group-form");
        if let Some(problem) = self.original.as_ref().and_then(|g| g.group_error.clone()) {
            body = body.child(div().text_size(rems(0.875)).text_color(danger).child(problem));
        }
        if let Some(error) = &self.error {
            body = body.child(div().text_size(rems(0.875)).text_color(danger).child(error.clone()));
        }
        let organization = ui::form_section(tr("Organization"), tr("Name this group and choose where it belongs."), cx)
            .border_t_0()
            .pt_0()
            .child(ui::field(tr("Group name"), self.input(&self.name)))
            .child(
                ui::field(tr("Parent group"), self.select(&self.parent))
                    .child(ui::hint(tr("Choose where this group belongs."), cx)),
            );
        let defaults = draft.as_ref().map(|d| d.defaults.clone()).unwrap_or_default();
        let auth = self.auth.read(cx).selected_value().cloned().flatten();
        let connection_set = [!self.user.read(cx).value().trim().is_empty() || self.os_user, !self.port.read(cx).value().trim().is_empty(), auth.is_some()]
            .iter()
            .filter(|set| **set)
            .count();
        let advanced_set = [
            self.jumps.is_some(),
            !self.keepalive.read(cx).value().trim().is_empty(),
            !self.missed.read(cx).value().trim().is_empty(),
            !self.timeout.read(cx).value().trim().is_empty(),
        ]
        .iter()
        .filter(|set| **set)
        .count();
        let os_user = self.os_user;
        let busy = self.busy;
        let user_field = ui::field(tr("Username"), self.input(&self.user).disabled(busy || os_user)).child(
            Checkbox::new("group-os-user")
                .xsmall()
                .label(tr("Use OS username"))
                .checked(os_user)
                .disabled(busy)
                .on_click(cx.listener(|this, checked: &bool, _, cx| {
                    this.os_user = *checked;
                    cx.notify();
                })),
        );
        let key_field = (auth == Some(AuthKind::Key)).then(|| ui::field(tr("SSH key"), self.select(&self.key)));
        let connection = self.settings_section(
            Part::Connection,
            tr("Connection defaults"),
            tr("Username, port and authentication"),
            connection_set,
            {
                div()
                    .child(ui::hint(
                        tr("Optional. Leave fields empty to use parent or app defaults. Hosts use these values only for fields set to inherit."),
                        cx,
                    ))
                    .child(ui::field_row().child(user_field).child(ui::field(tr("Port"), self.input(&self.port))))
                    .child(ui::field(tr("Authentication"), self.select(&self.auth)))
                    .children(key_field)
            },
            cx,
        );
        let mut jump = ui::field(tr("Jump hosts"), self.select(&self.jump_mode));
        if let Some(jumps) = &self.jumps {
            for (index, id) in jumps.iter().enumerate() {
                let name = self
                    .host_names
                    .iter()
                    .find(|(key, _)| key == id)
                    .map_or_else(|| message("Missing or conflicting host ({0})", &[&id]), |(_, name)| name.clone());
                jump = jump.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(rems(0.5))
                        .child(div().flex_1().min_w_0().truncate().text_size(rems(0.875)).child(format!("{}. {name}", index + 1)))
                        .child(
                            Button::new(("remove-jump", index))
                                .outline()
                                .small()
                                .label(tr("Remove"))
                                .disabled(busy)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(items) = &mut this.jumps
                                        && index < items.len()
                                    {
                                        items.remove(index);
                                    }
                                    cx.notify();
                                })),
                        ),
                );
            }
            jump = jump.child(ui::field_size(Select::new(&self.next_jump)).disabled(busy || jumps.len() >= MAX_JUMPS));
        }
        let advanced = self.settings_section(
            Part::Advanced,
            tr("Advanced SSH options"),
            tr("Jump hosts, keepalive and timeout"),
            advanced_set,
            {
                div().child(jump).child(
                    ui::field_row()
                        .child(ui::field(tr("Keepalive interval (seconds)"), self.input(&self.keepalive)))
                        .child(ui::field(tr("Missed keepalives"), self.input(&self.missed)))
                        .child(ui::field(tr("Connect timeout (seconds)"), self.input(&self.timeout))),
                )
            },
            cx,
        );
        let options = div()
            .flex_none()
            .overflow_hidden()
            .border_1()
            .border_color(border)
            .rounded(rems(0.7))
            .child(connection)
            .child(advanced.border_t_1().border_color(border));
        let mut fields = div().flex().flex_col().gap(rems(1.5)).child(organization).child(options);
        if busy {
            fields = fields.opacity(0.6);
        }
        body = body.child(fields);
        // A saved Group says how many hosts its changes reach.
        if let (Some(group), Ok(draft)) = (&self.original, draft) {
            let (groups, hosts) = self.reviewed.subtree_size(group);
            let subgroups = groups.saturating_sub(1);
            let settings_changed = draft.defaults != self.baseline.defaults || draft.parent_id != self.baseline.parent_id;
            if settings_changed && (hosts > 0 || subgroups > 0) {
                let mut affected = crate::i18n::host_count(hosts);
                if subgroups > 0 {
                    affected.push_str(&message(
                        if subgroups == 1 { " and {0} subgroup" } else { " and {0} subgroups" },
                        &[&subgroups],
                    ));
                }
                let text = message("These settings may affect {0}. Only inherited fields will change.", &[&affected]);
                let port_may_change = defaults.port != self.baseline.defaults.port || draft.parent_id != self.baseline.parent_id;
                body = body.child(
                    Self::notice(
                        div().child(text).when(port_may_change && hosts > 0, |notice| {
                            notice.child(
                                div()
                                    .mt(rems(0.25))
                                    .text_size(rems(0.75))
                                    .text_color(muted_foreground)
                                    .child(tr("If a host’s inherited port changes, its saved host-key pin will be cleared.")),
                            )
                        }),
                        cx,
                    )
                    .mt_0(),
                );
            }
        }
        // What a host in this Group would get.
        let mut effective = div().flex().flex_col().gap(rems(0.75)).child(self.disclosure(Part::Effective, tr("View effective defaults"), cx));
        if self.open.contains(&Part::Effective) {
            let rows = match draft {
                Ok(draft) => self.effective(draft),
                Err(_) => self.effective(&self.baseline),
            };
            effective = effective.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.6))
                    .rounded(rems(0.5))
                    .p(rems(0.85))
                    .bg(muted)
                    .text_size(rems(0.75))
                    .children(rows.into_iter().map(|(label, value, from)| {
                        div()
                            .grid()
                            .grid_cols(2)
                            .gap(rems(0.75))
                            .child(div().text_color(muted_foreground).child(label))
                            .child(
                                div()
                                    .min_w_0()
                                    .child(value)
                                    .child(div().text_size(rems(0.65)).text_color(muted_foreground).child(from)),
                            )
                    })),
            );
        }
        body = body.child(effective);
        // Deleting the Group lives apart from its settings.
        if let Some(group) = &self.original {
            let (groups, hosts) = self.reviewed.subtree_size(group);
            let mut manage = div().flex().flex_col().gap(rems(0.75)).child(self.disclosure(Part::Manage, tr("Manage group"), cx));
            if self.open.contains(&Part::Manage) {
                manage = manage.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(rems(0.75))
                        .p(rems(1.))
                        .border_1()
                        .border_color(border)
                        .rounded(rems(0.5))
                        .child(div().text_size(rems(0.875)).font_weight(FontWeight::MEDIUM).child(tr("Delete group and subgroups")))
                        .child(ui::hint(message(if groups == 2 { "Includes {0} descendant Group." } else { "Includes {0} descendant Groups." }, &[&groups.saturating_sub(1)]), cx))
                        .child(ui::hint(
                            message("All {0} hosts are preserved with their current effective settings, IDs and credential references. Membership and inheritance are removed.", &[&hosts]),
                            cx,
                        ))
                        .child(
                            div().child(
                                Button::new("delete-group")
                                    .outline()
                                    .child(ui::button_label(tr("Delete group…")))
                                    .disabled(busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.error = None;
                                        this.confirm = Some(Confirm::Delete);
                                        cx.notify();
                                    })),
                            ),
                        )
                        .child(
                            div()
                                .text_size(rems(0.75))
                                .font_family(ui::mono(cx))
                                .text_color(muted_foreground)
                                .child(message("Group ID: {0}", &[&group.group.id])),
                        ),
                );
            }
            body = body.child(manage);
        }
        body
    }

    /// The question over the editor, when it asks one.
    fn confirmation(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let confirm = self.confirm?;
        let busy = self.busy;
        let (title, description, keep, go): (_, String, _, _) = match confirm {
            Confirm::Upgrade => (
                tr("Enable Groups and inheritance"),
                tr("This upgrades the saved format and creates a local backup. Other devices must use a compatible version before shared changes sync. Confirm all other clients are updated or stopped.").into(),
                tr("Keep editing"),
                Button::new("confirm-upgrade")
                    .primary()
                    .child(ui::button_label(tr("Clients updated — save")))
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, window, cx| this.save(true, window, cx))),
            ),
            Confirm::Delete => {
                let (groups, hosts) = self.original.as_ref().map_or((1, 0), |g| self.reviewed.subtree_size(g));
                (
                    tr("Delete Group subtree?"),
                    message("Delete this Group and {0} descendant Groups. Keep all {1} hosts with their effective settings. Unsaved Group edits will be discarded.", &[&groups.saturating_sub(1), &hosts]),
                    tr("Keep editing"),
                    Button::new("confirm-delete")
                        .danger()
                        .child(ui::button_label(tr("Confirm delete")))
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, _, cx| this.delete(cx))),
                )
            }
        };
        let theme = cx.theme();
        let card = div()
            .id("group-confirm")
            .w(rems(24.))
            .max_w_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .border_1()
            .border_color(ui::mix(theme.foreground, gpui::transparent_black(), 0.1))
            .rounded(rems(0.7))
            .bg(theme.popover)
            .shadow_lg()
            .on_click(|_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.5))
                    .p(rems(1.))
                    .child(div().text_size(rems(1.)).font_weight(FontWeight::MEDIUM).child(title))
                    .child(
                        div()
                            .text_size(rems(0.875))
                            .line_height(gpui::relative(1.5))
                            .text_color(theme.muted_foreground)
                            .child(description),
                    ),
            )
            .child(
                ui::dialog_footer(
                    div()
                        .child(
                            Button::new("keep-editing")
                                .outline()
                                .child(ui::button_label(keep))
                                .disabled(busy)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.confirm = None;
                                    cx.notify();
                                })),
                        )
                        .child(go),
                    cx,
                )
                .px(rems(1.))
                .py(rems(1.)),
            );
        Some(
            div()
                .id("group-confirm-layer")
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(gpui::hsla(0., 0., 0., 0.2))
                .on_click(cx.listener(|this, _, _, cx| {
                    if !this.busy {
                        this.confirm = None;
                        cx.notify();
                    }
                }))
                .child(card)
                .into_any_element(),
        )
    }
}

impl Render for GroupEditor {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.refresh_hints(window, cx);
        let draft = self.draft(cx);
        let editing = self.original.is_some();
        let dirty = match &draft {
            Ok(draft) => draft != &self.baseline,
            Err(_) => true,
        };
        let description: SharedString = match &self.original {
            Some(group) => {
                let (_, hosts) = self.reviewed.subtree_size(group);
                message(if hosts == 1 { "{0} host · Library" } else { "{0} hosts · Library" }, &[&hosts]).into()
            }
            None => tr("Keep related hosts together in your library.").into(),
        };
        let close = Button::new("close-group-editor")
            .ghost()
            .small()
            .icon(ui::icon("close"))
            .tooltip(tr("Close editor"))
            .disabled(self.busy)
            .on_click(cx.listener(|this, _, window, cx| this.close(window, cx)));
        let header = ui::editor_header(
            "folder",
            if editing { tr("Edit group") } else { tr("New group") },
            description,
            Some(close.into_any_element()),
            cx,
        );
        let problem = draft.as_ref().err().filter(|_| dirty).cloned();
        let state: SharedString = match (&problem, editing, dirty) {
            (Some(problem), _, _) => problem.clone().into(),
            (None, true, true) => tr("Unsaved changes").into(),
            (None, true, false) => tr("All changes saved").into(),
            (None, false, _) => tr("Only a name is required").into(),
        };
        let can_save = !self.busy && draft.is_ok() && (!editing || dirty);
        let buttons = div()
            .child(
                Button::new("cancel-group")
                    .outline()
                    .child(ui::button_label(tr("Cancel")))
                    .disabled(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.close(window, cx))),
            )
            .child(
                Button::new("save-group")
                    .primary()
                    .child(ui::button_label(if self.busy {
                        tr("Saving…")
                    } else if editing {
                        tr("Save changes")
                    } else {
                        tr("Create group")
                    }))
                    .disabled(!can_save)
                    .on_click(cx.listener(|this, _, window, cx| this.save(false, window, cx))),
            );
        let mut bar = ui::action_bar(state, buttons, cx);
        if problem.is_some() {
            bar = bar.text_color(cx.theme().danger);
        }
        let body = self.body(&draft, cx);
        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .child(header)
            .child(body)
            .child(bar)
            .children(self.confirmation(cx))
    }
}
