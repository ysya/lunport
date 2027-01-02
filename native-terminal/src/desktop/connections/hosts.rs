//! The Hosts page, as the web interface lays it out: the column that narrows the hosts by collection, Group and tag; the page's
//! header with its actions; the search and the switch that chooses several hosts; the cards and their menu; and the bar and
//! dialogs that move, tag or delete hosts.
use crate::i18n::{message, tr};
use super::*;
use crate::ui;
use gpui::{AnyElement, ClickEvent, Div, ElementId, FontWeight, WeakEntity, relative, rems};
use gpui_component::{
    ActiveTheme, Disableable, IndexPath, Selectable, Sizable,
    button::{Button, ButtonVariants},
    menu::{ContextMenuExt, DropdownMenu, PopupMenu, PopupMenuItem},
    select::{SearchableVec, Select, SelectItem, SelectState},
};
use lunport_service::desktop_core::{ConnectionCheck, EditableHost, HostAuthentication, HostCheckTarget};
use crate::settings::access::{self, HostStep, Service, Weight};

/// The name the cards and Group rows share, so that their own actions appear while the pointer is over them.
const CARD: &str = "host-card";
/// The least width of a host card, and the space between cards.
const CARD_MIN: f32 = 18.;
const CARD_GAP: f32 = 0.6;
/// The width of a dialog that asks one thing.
const DIALOG_WIDTH: f32 = 30.;

/// Filtered rows have different indices. Keep the destination ID with the displayed path.
#[derive(Clone)]
pub(super) struct Destination {
    pub(super) id: Option<String>,
    path: SharedString,
}

impl SelectItem for Destination {
    type Value = Self;

    fn title(&self) -> SharedString {
        self.path.clone()
    }

    fn value(&self) -> &Self {
        self
    }
}

/// What a dialog over the Hosts page does to the hosts it was opened on.
pub(super) enum Change {
    Move(Entity<SelectState<SearchableVec<Destination>>>),
    Tag(Entity<InputState>),
    Delete,
}

/// The dialog that moves, tags or deletes hosts.
pub(super) struct Organize {
    pub(super) change: Change,
    ids: Vec<String>,
    busy: bool,
}

pub(super) struct HostCheck {
    target: HostCheckTarget,
    generation: u64,
    busy: bool,
    outcome: Option<ConnectionCheck>,
    error: Option<String>,
}

/// A change the details make to a host's AI access.
pub(super) struct AiChange {
    host: String,
    /// The change was made and the library is being read again, so the details still show what was true before it.
    written: bool,
    /// Until the library has been read again the button stays off, so that a second press cannot undo the first.
    busy: bool,
    error: Option<String>,
}

/// The host whose details are open once a click has selected `id`: details that are open follow the selection, and closed
/// details stay closed.
fn details_following(open: Option<&str>, id: &str) -> Option<String> {
    open.map(|_| id.to_owned())
}

/// The host whose details are open once the details button of `id` was pressed: its own details close, and it takes the
/// place of any other host's.
fn details_toggled(open: Option<&str>, id: &str) -> Option<String> {
    (open != Some(id)).then(|| id.to_owned())
}

impl Connections {
    pub(super) fn inspected_host(&self) -> Option<&EditableHost> {
        let id = self.inspected.as_ref().filter(|_| self.page == Page::Hosts)?;
        self.entries.as_ref()?.snapshot.as_ref()?.hosts.iter().find(|host| &host.id == id)
    }

    pub(super) fn forget_other_host_check(&mut self) {
        if let Some(check) = &self.host_check
            && !self.inspected_host().is_some_and(|host| host.check_target() == check.target)
        {
            self.host_check = None;
        }
    }

    pub(super) fn host_connection_check(&self, section: Div, cx: &mut Context<Self>) -> Option<Div> {
        let host = self.inspected_host()?;
        let check = self.host_check.as_ref();
        let busy = check.is_some_and(|check| check.busy);
        let label = check_label(host, busy);
        let mut section = section
            .child(ui::hint(tr(host.check_description()), cx))
            .child(div().child(
                ui::small_button("details-check-host", busy.then_some("loader-circle"), label)
                    .outline()
                    .disabled(busy || host.group_error.is_some())
                    .on_click(cx.listener(|this, _, _, cx| this.check_inspected_host(cx))),
            ));
        if let Some(check) = check {
            if let Some(found) = &check.outcome {
                let theme = cx.theme();
                let tone = if found.reachable { theme.primary } else { theme.muted_foreground };
                section = section.child(div().flex().flex_col().gap(rems(0.25))
                    .child(ui::hint(crate::ai_request::reveal(&found.label), cx).text_color(tone))
                    .child(ui::hint(found.summary(), cx))
                    .children(found.via_jump.then(|| ui::hint(
                        tr("Use “Verify server fingerprint…” in the host's editor to check through the configured jump route."),
                        cx,
                    ))));
            }
            if let Some(error) = &check.error {
                section = section.child(
                    ui::hint(crate::ai_request::reveal(error), cx).text_color(cx.theme().danger)
                );
            }
        }
        Some(section)
    }

    /// What AI clients may do with the host whose details are open, and the one step that changes it from here. The settings
    /// stay the place where everything else about AI access is changed, and the box opens them on this host's row.
    pub(super) fn host_ai_access(&self, host: &HostCard, cx: &mut Context<Self>) -> Option<Div> {
        let (service, mode) = self.entries.as_ref()?.ai?;
        // A host the access rows do not list is one whose access could not be read.
        let unknown = access::HostAccess::default();
        let (service, allowed) = match &host.ai {
            Some(allowed) => (service, allowed),
            None => (Service::Unknown, &unknown),
        };
        let theme = cx.theme();
        let (border, muted, warning, danger, success) =
            (theme.border, theme.muted_foreground, theme.warning, theme.danger, theme.success);
        let change = self.ai_change.as_ref().filter(|change| change.host == host.id);
        let busy = self.ai_change.as_ref().is_some_and(|change| change.busy);
        let source = access::source(allowed.direct, allowed.via());
        let live = service == Service::On && allowed.allowed();
        let state = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_x(rems(0.375))
            .text_size(rems(0.8))
            .when(live, |state| state.child(ui::icon("check").size(rems(0.875)).text_color(success)))
            .child(div().font_weight(FontWeight::MEDIUM).child(access::state(service, allowed.allowed())))
            .children(source.map(|source| div().text_color(muted).child(format!("· {source}"))));
        let notes = access::host_notes(service, mode, allowed).into_iter().map(|(text, weight)| {
            ui::hint(text, cx).when(weight == Weight::Warning, |note| note.text_color(warning))
        });
        let id = host.id.clone();
        let step = match access::host_step(service, allowed) {
            HostStep::Nothing => None,
            HostStep::Allow => Some(
                ui::small_button("details-ai-allow", busy.then_some("loader-circle"), access::allow_label(service, "Allow host"))
                    .outline()
                    .disabled(busy)
                    .on_click(cx.listener(move |this, _, _, cx| this.set_host_ai(id.clone(), true, cx))),
            ),
            HostStep::RemoveDirect => Some(
                ui::small_button("details-ai-remove", busy.then_some("loader-circle"), access::remove_label(service))
                    .outline()
                    .disabled(busy)
                    .on_click(cx.listener(move |this, _, _, cx| this.set_host_ai(id.clone(), false, cx))),
            ),
            HostStep::ViewGroup => {
                // A Group the library does not name has no row to open on; the host's own row says the same.
                let target = allowed
                    .group
                    .as_ref()
                    .map_or_else(|| settings::AiTarget::Host(id.clone()), |(group, _)| settings::AiTarget::Group(group.clone()));
                Some(
                    ui::small_button("details-ai-group", None, tr("View Group access"))
                        .outline()
                        .on_click(move |_, _, cx| settings::open_ai_access_at(target.clone(), cx)),
                )
            }
        };
        let steps = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(rems(0.5))
            .children(step)
            .when(service == Service::Off, |steps| {
                steps.child(
                    ui::small_button("details-ai-switch", None, tr("Open AI access"))
                        .ghost()
                        .on_click(|_, _, cx| settings::open_ai_access(cx)),
                )
            });
        let manage = host.id.clone();
        Some(
            div()
                .flex()
                .flex_col()
                .gap(rems(0.5))
                .p(rems(0.75))
                .border_1()
                .border_color(border)
                .rounded(rems(0.5))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(rems(0.5))
                        .child(div().text_size(rems(0.875)).font_weight(FontWeight::MEDIUM).child(tr("AI access")))
                        .child(
                            ui::small_button("details-ai-manage", None, tr("Manage AI access"))
                                .outline()
                                .on_click(move |_, _, cx| {
                                    settings::open_ai_access_at(settings::AiTarget::Host(manage.clone()), cx)
                                }),
                        ),
                )
                .child(state)
                .children(notes)
                .child(steps)
                .children(change.and_then(|change| change.error.as_deref()).map(|error| {
                    ui::hint(crate::ai_request::reveal(error), cx).text_color(danger)
                })),
        )
    }

    /// Gives the host AI access of its own or takes it away, as its row in the AI access settings does. Taking it away also
    /// withdraws what an AI client waits for on the host.
    fn set_host_ai(&mut self, id: String, allowed: bool, cx: &mut Context<Self>) {
        let Source::Owned { core, .. } = cx.global::<Windows>().source.clone() else {
            return;
        };
        if self.ai_change.as_ref().is_some_and(|change| change.busy) {
            return;
        }
        self.ai_change = Some(AiChange { host: id.clone(), written: false, busy: true, error: None });
        let host = id.clone();
        let work = cx.background_executor().spawn(async move { core.set_ai_host_allowed(&host, allowed) });
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |this, cx| {
                if let Some(change) = this.ai_change.as_mut().filter(|change| change.host == id) {
                    change.written = true;
                    change.error = result.err();
                }
                this.refresh(cx);
                // A request the change withdrew leaves its window.
                cx.defer(crate::ai_request::sync);
            });
        })
        .detach();
        cx.notify();
    }

    /// Lets the details change AI access again once the library read after a change shows what the change left. A change that
    /// went through is forgotten; one that failed keeps its reason.
    pub(super) fn settle_ai_change(&mut self) {
        if let Some(change) = self.ai_change.as_mut().filter(|change| change.written) {
            change.busy = false;
            if change.error.is_none() {
                self.ai_change = None;
            }
        }
    }

    /// The AI access of the hosts in the state the interface preview names, set in the preview's own unsaved access so that
    /// the buttons and the settings they open act on what is shown. `details-ai…` opens the details of `host`, which is in
    /// `group`; `hosts-ai…` only marks the cards. Two states cannot be set there and are made up in what the window read:
    /// `details-ai-down` and `details-ai-unavailable`.
    #[cfg(debug_assertions)]
    pub(super) fn preview_ai(&mut self, state: &str, host: &str, group: &str, cx: &mut Context<Self>) {
        use lunport_service::desktop_core::ai::ApprovalMode;
        let Source::Owned { core, .. } = cx.global::<Windows>().source.clone() else {
            return;
        };
        let cards = state.starts_with("hosts-ai");
        if !cards {
            self.selected = Some(host.into());
            self.inspected = Some(host.into());
        }
        let made_up = match state {
            "details-ai-down" => Some(Service::Down),
            "details-ai-unavailable" => Some(Service::Unknown),
            _ => None,
        };
        if let Some(service) = made_up {
            self.ai_preview = Some((service, host.into()));
            self.make_up_ai();
            return cx.notify();
        }
        // Whether AI access is on, the host's own access, its Group's, and Auto-log.
        let (on, direct, via, auto) = match state {
            "details-ai-direct" => (true, true, false, false),
            "details-ai-group" | "hosts-ai" => (true, false, true, false),
            "details-ai-both" => (true, true, true, false),
            "details-ai-paused" => (false, true, false, false),
            "hosts-ai-paused" => (false, false, true, false),
            "details-ai-off" => (false, false, false, false),
            "details-ai-auto-log" => (true, false, false, true),
            "details-ai-auto-log-allowed" => (true, true, false, true),
            _ => (true, false, false, false),
        };
        let (host, group) = (host.to_owned(), group.to_owned());
        let work = cx.background_executor().spawn(async move {
            core.set_ai_enabled(on)?;
            core.set_ai_approval_mode(if auto { ApprovalMode::AutoLog } else { ApprovalMode::Ask }, auto)?;
            let rows = core.ai_access_rows()?;
            for row in &rows.hosts {
                // The cards show a host with access of its own beside one a Group allows.
                core.set_ai_host_allowed(&row.id, if row.id == host { direct } else { cards })?;
            }
            if let Some(row) = rows.groups.iter().find(|row| row.id == group) {
                core.set_ai_group_allowed(row, &rows.generation, via)?;
            }
            Ok::<_, String>(())
        });
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |view, cx| {
                view.refresh(cx);
                if let Err(error) = result {
                    eprintln!("{error}");
                }
            });
        })
        .detach();
    }

    /// Puts the state of AI access the interface preview made up over what the window read, each time it reads the library.
    #[cfg(debug_assertions)]
    pub(super) fn make_up_ai(&mut self) {
        let (Some((service, host)), Some(entries)) = (&self.ai_preview, &mut self.entries) else {
            return;
        };
        entries.ai = Some((*service, Default::default()));
        if let Some(card) = entries.hosts.iter_mut().find(|card| &card.id == host) {
            // Access the host has of its own while the service is down; nothing that could be read otherwise.
            let mut allowed = access::HostAccess::default();
            allowed.direct = true;
            card.ai = (*service == Service::Down).then_some(allowed);
        }
    }

    fn check_inspected_host(&mut self, cx: &mut Context<Self>) {
        let Some(host) = self.inspected_host().filter(|host| host.group_error.is_none()).cloned() else {
            return;
        };
        let Source::Owned { core, runtime } = cx.global::<Windows>().source.clone() else {
            return;
        };
        self.forget_other_host_check();
        if self.host_check.as_ref().is_some_and(|check| check.busy) {
            return;
        }
        let generation = self.next_host_check;
        self.next_host_check = self.next_host_check.wrapping_add(1);
        let outcome = self.host_check.take().and_then(|check| check.outcome);
        self.host_check = Some(HostCheck {
            target: host.check_target(),
            generation,
            busy: true,
            outcome,
            error: None,
        });
        let work = cx.background_executor().spawn(async move {
            #[cfg(debug_assertions)]
            if std::env::args_os().nth(1).is_some_and(|flag| flag == "--preview") {
                return Ok(ConnectionCheck {
                    label: match host.route.as_ref().map(|route| &route.kind) {
                        Some(lunport_service::desktop_core::cloud::TransportKind::GcpIap { .. }) => tr("Reachable through IAP · 12 ms"),
                        Some(lunport_service::desktop_core::cloud::TransportKind::AwsSsm { .. }) => tr("Reachable through SSM · 12 ms"),
                        None => tr("Port reachable · 12 ms"),
                    }.into(),
                    reachable: true,
                    checked_at_ms: 0,
                    elapsed_ms: 12,
                    via_jump: false,
                });
            }
            core.check_host_connection(&runtime, &host)
        });
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |this, cx| {
                this.forget_other_host_check();
                let Some(check) = this.host_check.as_mut().filter(|check| check.generation == generation) else {
                    return;
                };
                check.busy = false;
                match result {
                    Ok(found) => check.outcome = Some(found),
                    Err(error) => check.error = Some(error),
                }
                cx.notify();
            });
        }).detach();
        cx.notify();
    }
}

impl Connections {
    /// The column that narrows the page: every host, those that need attention, each Group and each tag.
    pub(super) fn collections(&self, entries: &Entries, compact: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (border, background, muted) = (theme.border, theme.background, theme.muted_foreground);
        let find = self.find.read(cx).value().trim().to_lowercase();
        let found = |name: &str| find.is_empty() || name.to_lowercase().contains(&find);
        let attention = entries.hosts.iter().filter(|host| !host.ready).count();
        let mut list = div()
            .id("collections")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(rems(0.15))
            .px(rems(0.5))
            .pt(rems(0.25))
            .pb(rems(1.))
            .child(
                ui::collection_item("scope-all", "server", tr("All hosts"), entries.hosts.len(), self.scope == Scope::All, cx)
                    .on_click(cx.listener(|this, _, window, cx| this.browse(Scope::All, window, cx))),
            )
            .child(
                uncounted_item("scope-recent", "clock-3", tr("Recent"), self.scope == Scope::Recent, cx)
                    .on_click(cx.listener(|this, _, window, cx| this.browse(Scope::Recent, window, cx))),
            )
            .child(
                ui::collection_item(
                    "scope-attention",
                    "circle-alert",
                    tr("Needs attention"),
                    attention,
                    self.scope == Scope::NeedsAttention,
                    cx,
                )
                .on_click(cx.listener(|this, _, window, cx| this.browse(Scope::NeedsAttention, window, cx))),
            );

        // The Groups' heading, with a new Group and the order of Groups beside it.
        let mut group_actions: Vec<AnyElement> = Vec::new();
        if entries.editable {
            group_actions.push(
                heading_button("new-group", "plus", tr("New group"))
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::NewGroup(None), window, cx)))
                    .into_any_element(),
            );
        }
        if let Some(snapshot) = entries.snapshot.as_ref().filter(|_| entries.editable) {
            let sortable = snapshot.groups.custom_order() && !snapshot.groups.order_paused() && find.is_empty();
            let view = cx.entity().downgrade();
            group_actions.push(
                heading_button("group-sorting", "ellipsis", tr("Group sorting"))
                    .disabled(snapshot.groups.order_paused() || !find.is_empty())
                    .dropdown_menu_with_anchor(gpui::Corner::TopRight, move |menu: PopupMenu, _, _| {
                        let view = view.clone();
                        menu.item(
                            PopupMenuItem::new(tr("Sort groups by name"))
                                .icon(ui::icon("arrow-down-a-z"))
                                .disabled(!sortable)
                                .on_click(move |_, _, cx| sort_groups(&view, cx)),
                        )
                    })
                    .into_any_element(),
            );
        }
        list = list.child(self.collection_heading(
            "collection-groups",
            tr("Groups"),
            self.groups_open,
            |this| this.groups_open = !this.groups_open,
            group_actions,
            cx,
        ));
        if self.groups_open {
            let searching = !find.is_empty();
            let shown: Vec<&GroupRow> = if searching {
                entries.groups.iter().filter(|group| found(&group.path)).collect()
            } else {
                entries.groups.iter().filter(|group| group.parent.is_none()).collect()
            };
            list = list.child(self.group_tree(&shown, &entries.groups, searching, entries.editable, cx));
            let ungrouped = entries.hosts.iter().filter(|host| host.group.is_none()).count();
            if found("ungrouped") {
                list = list.child(
                    ui::collection_item(
                        "scope-ungrouped",
                        "folder-open",
                        tr("Ungrouped"),
                        ungrouped,
                        self.scope == Scope::Ungrouped,
                        cx,
                    )
                    .pl(rems(1.1))
                    .when(entries.editable, |row| self.host_drop_target(row, None, cx))
                    .on_click(cx.listener(|this, _, window, cx| this.browse(Scope::Ungrouped, window, cx))),
                );
            } else if shown.is_empty() {
                list = list.child(collection_empty(tr("No matching groups"), cx));
            }
        }

        list = list.child(self.collection_heading(
            "collection-tags",
            tr("Tags"),
            self.tags_open,
            |this| this.tags_open = !this.tags_open,
            Vec::new(),
            cx,
        ));
        if self.tags_open {
            let tags: Vec<_> = entries.tags().into_iter().filter(|(tag, _)| found(tag)).collect();
            if tags.is_empty() {
                list = list.child(collection_empty(
                    if find.is_empty() { tr("No tags yet") } else { tr("No matching tags") },
                    cx,
                ));
            }
            for (index, (tag, count)) in tags.into_iter().enumerate() {
                let scope = Scope::Tag(tag.to_owned());
                let chosen = self.scope == scope;
                list = list.child(
                    ui::collection_item(
                        ElementId::NamedInteger("scope-tag".into(), index as u64),
                        "hash",
                        tag.to_owned(),
                        count,
                        chosen,
                        cx,
                    )
                    .pl(rems(1.1))
                    .on_click(cx.listener(move |this, _, window, cx| this.browse(scope.clone(), window, cx))),
                );
            }
        }

        div()
            .w(rems(ui::COLLECTIONS_WIDTH))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .border_r_1()
            .border_color(border)
            .bg(background)
            .child(
                div()
                    .px(rems(0.85))
                    .pt(rems(1.))
                    .pb(rems(0.5))
                    .text_size(rems(0.8))
                    .font_weight(FontWeight::BOLD)
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(tr("Browse"))
                    .when(compact, |heading| {
                        heading.child(
                            Button::new("close-browse")
                                .ghost()
                                .xsmall()
                                .icon(ui::icon("close"))
                                .tooltip(tr("Close Browse"))
                                .on_click(cx.listener(|this, _, window, cx| this.close_browse(window, cx))),
                        )
                    }),
            )
            .child(
                div().mx(rems(0.55)).mb(rems(0.5)).child(
                    Input::new(&self.find)
                        .h(rems(2.))
                        .text_size(rems(0.75))
                        .prefix(ui::icon("search").size(rems(0.875)).text_color(muted)),
                ),
            )
            .child(list)
    }

    /// A heading of the browse column that opens and closes its section, with the section's own actions beside it.
    fn collection_heading(
        &self,
        id: &'static str,
        label: &'static str,
        open: bool,
        toggle: fn(&mut Self),
        actions: Vec<AnyElement>,
        cx: &mut Context<Self>,
    ) -> Div {
        let hover = cx.theme().accent;
        div()
            .mt(rems(0.6))
            .pt(rems(0.55))
            .border_t_1()
            .border_color(cx.theme().border)
            .flex()
            .items_center()
            .child(
                div()
                    .id(id)
                    .flex_1()
                    .min_w_0()
                    .px(rems(0.55))
                    .py(rems(0.45))
                    .flex()
                    .items_center()
                    .gap(rems(0.55))
                    .rounded(rems(0.4))
                    .cursor_pointer()
                    .text_size(rems(0.8))
                    .font_weight(FontWeight::SEMIBOLD)
                    .hover(move |heading| heading.bg(hover))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        toggle(this);
                        cx.notify();
                    }))
                    .child(ui::icon(if open { "chevron-down" } else { "chevron-right" }))
                    .child(label),
            )
            .children(actions)
    }

    /// Groups as the browse column lists them: each with its number of hosts, the switch that shows its subgroups and its
    /// settings. While the column is searched, every Group that matches, with where it is.
    fn group_tree(
        &self,
        shown: &[&GroupRow],
        all: &[GroupRow],
        searching: bool,
        editable: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme();
        let (muted, primary, foreground, hover, border) =
            (theme.muted_foreground, theme.primary, theme.foreground, theme.accent, theme.border);
        let mut column = div().flex().flex_col().gap(rems(0.15));
        // A Group is dragged onto another of the same parent, as the web interface reorders them; not while the column is
        // searched, where Groups of different parents are listed together.
        let reorder = editable && !searching;
        let siblings: Vec<String> = shown.iter().map(|group| group.id.clone()).collect();
        for group in shown {
            let scope = Scope::Group(group.id.clone());
            let chosen = self.scope == scope;
            let children: Vec<&GroupRow> = all
                .iter()
                .filter(|inner| inner.parent.as_deref() == Some(group.id.as_str()))
                .collect();
            let expanded = !searching && self.expanded.contains(&group.id);
            let id = group.id.clone();
            let mut row = div()
                .id(SharedString::from(format!("group-{}", group.id)))
                .group(CARD)
                .min_w(rems(8.))
                .flex()
                .items_center()
                .rounded(rems(0.4))
                .text_color(if chosen { primary } else { foreground })
                .when(chosen, |row| row.bg(ui::selected(cx)))
                .when(!chosen, |row| row.hover(move |row| row.bg(hover)))
                .child(
                    div()
                        .id(SharedString::from(format!("group-open-{}", group.id)))
                        .flex_1()
                        .min_w_0()
                        .px(rems(0.5))
                        .py(rems(0.4))
                        .flex()
                        .items_center()
                        .gap(rems(0.4))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, window, cx| this.browse(scope.clone(), window, cx)))
                        .child(
                            div()
                                .size(rems(1.25))
                                .flex_none()
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(ui::icon("folder").size(rems(1.)).text_color(primary)),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(rems(0.8))
                                        .font_weight(FontWeight::BOLD)
                                        .child(group.name.clone()),
                                )
                                .child(div().text_size(rems(0.7)).text_color(muted).child(crate::i18n::host_count(group.hosts)))
                                .when(searching && group.parent.is_some(), |text| {
                                    text.child(div().truncate().text_size(rems(0.7)).text_color(muted).child(group.path.clone()))
                                }),
                        ),
                );
            if !searching && !children.is_empty() {
                row = row.child(
                    div()
                        .id(SharedString::from(format!("group-toggle-{}", group.id)))
                        .h_full()
                        .px(rems(0.3))
                        .flex()
                        .items_center()
                        .cursor_pointer()
                        .text_color(muted)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if !this.expanded.remove(&id) {
                                this.expanded.insert(id.clone());
                            }
                            cx.notify();
                        }))
                        .child(ui::icon(if expanded { "chevron-down" } else { "chevron-right" }).size(rems(1.))),
                );
            }
            if editable {
                row = self.host_drop_target(row, Some(group.id.clone()), cx);
                let id = group.id.clone();
                row = row.child(
                    div()
                        .id(SharedString::from(format!("group-edit-{}", group.id)))
                        .h_full()
                        .px(rems(0.3))
                        .flex()
                        .items_center()
                        .cursor_pointer()
                        .text_color(muted)
                        .group(ui::HOVER)
                        .tooltip(|window, cx| gpui_component::tooltip::Tooltip::new(tr("Edit group")).build(window, cx))
                        .on_click(cx.listener(move |this, _, window, cx| this.launch(Open::EditGroup(id.clone()), window, cx)))
                        .child(ui::hover_tint(Some(primary), || ui::icon("pencil").size(rems(0.875)))),
                );
            }
            if reorder {
                let dragged = GroupDrag {
                    id: group.id.clone(),
                    name: group.name.clone(),
                    siblings: siblings.clone(),
                };
                let (target, over) = (group.id.clone(), group.id.clone());
                row = row
                    .on_drag(dragged, |drag, _, _, cx| cx.new(|_| drag.clone()))
                    .drag_over::<GroupDrag>(move |style, drag, _, cx| {
                        if drag.id != over && drag.siblings.contains(&over) {
                            style.bg(ui::selected(cx))
                        } else {
                            style
                        }
                    })
                    .on_drop(cx.listener(move |this, drag: &GroupDrag, _, cx| this.place_group(drag, &target, cx)));
            }
            column = column.child(row);
            if expanded && !children.is_empty() {
                column = column.child(
                    div()
                        .ml(rems(0.7))
                        .pl(rems(0.35))
                        .border_l_1()
                        .border_color(border)
                        .child(self.group_tree(&children, all, false, editable, cx)),
                );
            }
        }
        column
    }

    /// A drop only preselects a destination. The user reviews it before any host changes.
    fn host_drop_target(
        &self,
        row: gpui::Stateful<Div>,
        target: Option<String>,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        row.drag_over::<HostDrag>(|style, _, _, cx| style.bg(ui::selected(cx)).border_1().border_color(cx.theme().primary))
            .on_drop(cx.listener(move |this, drag: &HostDrag, window, cx| {
                let ids = if this.selecting && this.checked.contains(&drag.id) {
                    this.checked.iter().cloned().collect()
                } else {
                    vec![drag.id.clone()]
                };
                this.open_organize(ids, Kind::MoveTo(target.clone()), window, cx);
            }))
    }

    /// Shows the hosts of a collection, a Group or a tag, as a press in the browse column does.
    fn browse(&mut self, scope: Scope, window: &mut Window, cx: &mut Context<Self>) {
        if self.compact_browse_open {
            self.close_browse(window, cx);
        }
        if let Scope::Group(id) = &scope {
            self.groups_open = true;
            self.expanded.insert(id.clone());
        }
        self.hosts_scroll.set_offset(gpui::point(px(0.), px(0.)));
        self.scope = scope;
        self.selected = None;
        self.inspected = None;
        self.reveal = None;
        self.selecting = false;
        self.checked.clear();
        cx.notify();
    }

    pub(super) fn close_browse(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.compact_browse_open = false;
        self.search.update(cx, |input, cx| input.focus(window, cx));
        cx.notify();
    }

    fn scope_title(&self, entries: &Entries) -> String {
        match &self.scope {
            Scope::All => tr("All hosts").into(),
            Scope::Recent => tr("Recent").into(),
            Scope::NeedsAttention => tr("Needs attention").into(),
            Scope::Ungrouped => tr("Ungrouped").into(),
            Scope::Tag(tag) => format!("# {tag}"),
            Scope::Group(id) => entries
                .groups
                .iter()
                .find(|group| &group.id == id)
                .map_or_else(|| tr("Unavailable group").into(), |group| group.name.clone()),
        }
    }

    /// Where the page is, above a Group's or a tag's title: back to every host, and up through the Groups it is in.
    fn breadcrumb(&self, entries: &Entries, cx: &mut Context<Self>) -> Option<AnyElement> {
        let theme = cx.theme();
        let (muted, primary, foreground) = (theme.muted_foreground, theme.primary, theme.foreground);
        let link = |id: SharedString, label: SharedString, scope: Scope, cx: &mut Context<Self>| {
            div()
                .id(id)
                .cursor_pointer()
                .group(ui::HOVER)
                .on_click(cx.listener(move |this, _, window, cx| this.browse(scope.clone(), window, cx)))
                .child(ui::hover_tint(Some(primary), move || label.clone()))
                .into_any_element()
        };
        let mut parts: Vec<AnyElement> = vec![link("crumb-hosts".into(), tr("Hosts").into(), Scope::All, cx)];
        match &self.scope {
            Scope::Tag(_) => {
                parts.push(div().child("/").into_any_element());
                parts.push(div().child(tr("Tags")).into_any_element());
            }
            Scope::Group(id) => {
                parts.push(div().child("/").into_any_element());
                parts.push(div().child(tr("Groups")).into_any_element());
                // The Groups from the outermost down to this one.
                let mut trail = Vec::new();
                let mut next = Some(id.clone());
                while let Some(current) = next.take() {
                    let Some(group) = entries.groups.iter().find(|group| group.id == current) else {
                        break;
                    };
                    if trail.len() > entries.groups.len() {
                        break;
                    }
                    trail.push(group);
                    next = group.parent.clone();
                }
                for group in trail.into_iter().rev() {
                    parts.push(div().child("/").into_any_element());
                    if &group.id == id {
                        parts.push(div().text_color(foreground).child(group.name.clone()).into_any_element());
                    } else {
                        parts.push(link(
                            format!("crumb-{}", group.id).into(),
                            group.name.clone().into(),
                            Scope::Group(group.id.clone()),
                            cx,
                        ));
                    }
                }
            }
            _ => return None,
        }
        Some(
            div()
                .mb(rems(0.8))
                .flex()
                .flex_wrap()
                .items_center()
                .gap(rems(0.5))
                .text_size(rems(0.75))
                .font_weight(FontWeight::NORMAL)
                .text_color(muted)
                .children(parts)
                .into_any_element(),
        )
    }

    fn host_card(&self, index: usize, host: &HostCard, show_path: bool, editable: bool, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let (danger, muted, primary, border, card, background) =
            (theme.danger, theme.muted_foreground, theme.primary, theme.border, theme.group_box, theme.background);
        let selecting = self.selecting;
        let chosen = if selecting {
            self.checked.contains(&host.id)
        } else {
            self.selected.as_deref() == Some(host.id.as_str())
        };
        let connection = format!(
            "{}{}",
            host.cloud.as_ref().map_or("SSH", CloudRoute::provider),
            if host.user.is_empty() { String::new() } else { format!(" · {}", host.user) }
        );
        let path = if host.path.is_empty() { tr("Ungrouped").to_owned() } else { host.path.clone() };
        // A host that access is saved for carries a mark, faded while that access does not apply.
        let ai_mark = self.entries.as_ref().and_then(|entries| entries.ai).and_then(|(service, _)| {
            let mark = access::host_mark(service, host.ai.as_ref()?)?;
            Some((mark, service == Service::On))
        });
        let success = theme.success;
        let mut actions = div().flex_none().flex().items_center().pr(rems(0.4));
        if !selecting {
            let view = cx.weak_entity();
            let (id, address, ready, routed) = (host.id.clone(), host.address.clone(), host.ready, host.cloud.is_some());
            let (connect, inspect) = (id.clone(), id.clone());
            let inspecting = self.inspected.as_deref() == Some(host.id.as_str());
            actions = actions
                .child(
                    ui::icon_button(("host-details", index), "info", tr("Connection details"))
                        .selected(inspecting)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            // The press belongs to the button, not to the card under it.
                            cx.stop_propagation();
                            this.inspected = details_toggled(this.inspected.as_deref(), &inspect);
                            this.selected = Some(inspect.clone());
                            cx.notify();
                        })),
                )
                .child(
                    ui::icon_button(("host-connect", index), if ready { "arrow-up-right" } else { "pencil" },
                        if ready { tr("Connect") } else { tr("Edit host…") })
                        .disabled(!ready && !editable)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.connect(&connect, ready, false, window, cx);
                        })),
                )
                .child(
                    ui::icon_button(("host-actions", index), "ellipsis", tr("Host actions"))
                        .dropdown_menu_with_anchor(gpui::Corner::TopRight, move |menu, _, cx| {
                            host_menu(menu, &view, &id, &address, ready, routed, editable, cx)
                        }),
                );
        }
        let checkbox = selecting.then(|| {
            div()
                .absolute()
                .left(rems(0.65))
                .top_0()
                .bottom_0()
                .flex()
                .items_center()
                .text_color(muted)
                .child(if chosen {
                    ui::icon("check").size(rems(1.)).into_any_element()
                } else {
                    div().size(rems(1.)).rounded(rems(0.25)).border_1().border_color(muted).into_any_element()
                })
        });
        let id = host.id.clone();
        let ready = host.ready;
        // The card of a host that was just created is where the page scrolls to.
        let anchor = self
            .revealed
            .as_ref()
            .filter(|(revealed, _)| *revealed == host.id)
            .map(|(_, anchor)| anchor.clone());
        let surface = div()
            .id(ElementId::NamedInteger("host".into(), index as u64))
            .when(editable && (!selecting || chosen), |card| {
                let drag = HostDrag { id: host.id.clone(), name: host.name.clone() };
                card.on_drag(drag, |drag, _, _, cx| cx.new(|_| drag.clone()))
            })
            .anchor_scroll(anchor)
            .group(CARD)
            .relative()
            .min_h(rems(if show_path { 5.2 } else { 4.25 }))
            .min_w_0()
            .flex()
            .rounded(rems(0.4))
            .border_1()
            .cursor_pointer()
            .when(chosen, |surface| surface.bg(ui::selected(cx)).border_color(primary))
            .when(!chosen, |surface| {
                surface
                    .bg(ui::mix(card, background, 0.65))
                    .border_color(ui::mix(border, gpui::transparent_black(), 0.65))
                    .hover(move |surface| surface.bg(card).border_color(ui::mix(primary, border, 0.35)))
            })
            .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                if this.selecting {
                    if editable && !this.checked.remove(&id) {
                        this.checked.insert(id.clone());
                    }
                } else if event.click_count() >= 2 {
                    this.connect(&id, ready, false, window, cx);
                    return;
                } else {
                    this.inspected = details_following(this.inspected.as_deref(), &id);
                    this.selected = Some(id.clone());
                }
                cx.notify();
            }))
            .children(checkbox)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .pl(rems(if selecting { 2.3 } else { 0.8 }))
                    .py(rems(0.65))
                    .flex()
                    .flex_col()
                    .justify_center()
                    .gap(rems(0.25))
                    .child(
                        div()
                            .child(
                                div()
                                    .truncate()
                                    .text_size(rems(0.875))
                                    .line_height(relative(1.35))
                                    .font_weight(ui::WEIGHT_550)
                                    .child(host.name.clone()),
                            )
                            .when(show_path, |identity| {
                                identity.child(
                                    div()
                                        .truncate()
                                        .text_size(rems(0.7))
                                        .line_height(relative(1.3))
                                        .text_color(muted)
                                        .child(path),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(rems(0.55))
                            .min_w_0()
                            .child(
                                div()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .gap(rems(0.25))
                                    .text_size(rems(0.75))
                                    .line_height(relative(1.4))
                                    .text_color(muted)
                                    .child(div().truncate().child(connection)),
                            )
                            .when_some(ai_mark, |line, (mark, live)| {
                                line.child(
                                    div()
                                        .id(ElementId::NamedInteger("host-ai".into(), index as u64))
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .text_color(if live { success } else { muted })
                                        .when(!live, |mark| mark.opacity(0.55))
                                        .child(ui::icon("bot").size(rems(0.8)))
                                        .tooltip(move |window, cx| gpui_component::tooltip::Tooltip::new(mark.clone()).build(window, cx)),
                                )
                            })
                            .when(!host.ready, |line| {
                                line.child(
                                    div()
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .gap(rems(0.25))
                                        .text_size(rems(0.68))
                                        .line_height(relative(1.4))
                                        .text_color(danger)
                                        .child(ui::icon("triangle-alert").size(rems(0.75)).text_color(danger))
                                        .child(tr(host.readiness)),
                                )
                            }),
                    )
                    .when_some(host.cloud.as_ref(), |content, route| {
                        let account = crate::ai_request::reveal(&route.label());
                        content.child(
                            div()
                                .id(ElementId::NamedInteger("host-cloud-account".into(), index as u64))
                                .min_w_0()
                                .flex()
                                .items_center()
                                .gap(rems(0.3))
                                .text_size(rems(0.75))
                                .line_height(relative(1.4))
                                .text_color(muted)
                                .child(ui::icon("cloud").size(rems(0.8)))
                                .child(div().min_w_0().truncate().child(account.clone()))
                                .tooltip(move |window, cx| gpui_component::tooltip::Tooltip::new(account.clone()).build(window, cx)),
                        )
                    }),
            )
            .child(actions);
        if selecting {
            return surface.into_any_element();
        }
        let view = cx.entity().downgrade();
        let (id, address, routed) = (host.id.clone(), host.address.clone(), host.cloud.is_some());
        surface
            .context_menu(move |menu, _, cx| host_menu(menu, &view, &id, &address, ready, routed, editable, cx))
            .into_any_element()
    }

    /// Opens a session on a host that is ready, and the host's editor when it is not.
    fn connect(&mut self, id: &str, ready: bool, tmux: bool, window: &mut Window, cx: &mut Context<Self>) {
        let editable = self.entries.as_ref().is_some_and(|rows| rows.editable);
        self.launch(open_host_action(id, ready, editable, tmux), window, cx);
    }

    /// The page's search, with what clears it, and the switch that chooses several hosts.
    fn host_toolbar(&self, entries: &Entries, compact: bool, cx: &mut Context<Self>) -> Div {
        let muted = cx.theme().muted_foreground;
        let shortcut = if cfg!(target_os = "macos") { "⌘ F" } else { "Ctrl F" };
        let searched = !self.search.read(cx).value().is_empty();
        let suffix = if searched {
            Button::new("clear-search")
                .ghost()
                .xsmall()
                .icon(ui::icon("close").size(rems(0.875)))
                .tooltip(tr("Clear search"))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.search.update(cx, |input, cx| input.set_value("", window, cx));
                }))
                .into_any_element()
        } else {
            div().text_size(rems(0.7)).text_color(muted).child(shortcut).into_any_element()
        };
        let mut bar = div()
            .flex_none()
            .px(rems(ui::PAGE_INSET))
            .pb(rems(1.))
            .flex()
            .items_center()
            .gap(rems(0.8))
            .child(
                div()
                    .w(rems(30.))
                    .when(compact, |field| field.flex_1())
                    .flex_shrink()
                    .min_w_0()
                    .child(
                        Input::new(&self.search)
                            .h(rems(2.15))
                            .text_size(rems(0.85))
                            .prefix(ui::icon("search").text_color(muted))
                            .suffix(suffix),
                    ),
            );
        if compact {
            bar = bar.child(
                ui::small_button("browse-hosts", Some("panel-left-open"), tr("Browse"))
                    .outline()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.compact_browse_open = true;
                        this.find.update(cx, |input, cx| input.focus(window, cx));
                        cx.notify();
                    })),
            );
            if self.scope != Scope::All {
                bar = bar.child(
                    ui::small_button("clear-scope", None, tr("Clear scope"))
                        .ghost()
                        .tooltip(tr("Show all hosts"))
                        .on_click(cx.listener(|this, _, window, cx| this.browse(Scope::All, window, cx))),
                );
            }
        }
        if entries.editable {
            let selecting = self.selecting;
            let mut toggle = ui::small_button("select-hosts", None, if selecting { tr("Done") } else { tr("Select") })
                .selected(selecting)
                .disabled(!selecting && entries.hosts.is_empty())
                .tooltip(tr("Select multiple hosts"))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.selecting = !this.selecting;
                    this.checked.clear();
                    this.inspected = None;
                    cx.notify();
                }));
            toggle = if selecting { toggle } else { toggle.ghost() };
            // Growing keeps the row's gaps, which the layout drops beside an automatic margin. A compact row's search grows.
            bar = bar.child(div().when(!compact, |end| end.flex_grow()).flex().justify_end().child(toggle));
        }
        bar
    }

    fn new_host_action(&self) -> Open {
        match &self.scope {
            Scope::Group(id) => Open::NewHostInGroup(id.clone()),
            _ => Open::NewHost,
        }
    }

    /// The page's actions: a Group's own, a new host, and the menu of what else the library offers.
    fn host_actions(&self, entries: &Entries, cx: &mut Context<Self>) -> Option<Div> {
        if !entries.editable {
            return None;
        }
        let mut actions = div();
        if let Scope::Group(id) = &self.scope {
            let (edit, inside) = (id.clone(), id.clone());
            actions = actions
                .child(
                    ui::small_button("group-settings", Some("sliders-horizontal"), tr("Group settings"))
                        .outline()
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.launch(Open::EditGroup(edit.clone()), window, cx)
                        })),
                )
                .child(
                    ui::small_button("new-subgroup", Some("plus"), tr("New subgroup"))
                        .outline()
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.launch(Open::NewGroup(Some(inside.clone())), window, cx)
                        })),
                );
        }
        let view = cx.entity().downgrade();
        let owned = matches!(cx.global::<Windows>().source, Source::Owned { .. });
        Some(
            actions
                .child(
                    ui::button("new-host", Some("plus"), tr("New host"))
                        .primary()
                        .on_click(cx.listener(|this, _, window, cx| this.launch(this.new_host_action(), window, cx))),
                )
                .child(
                    Button::new("library-actions")
                        .outline()
                        .size(rems(2.))
                        .icon(ui::icon("ellipsis").size(rems(1.)))
                        .tooltip(tr("More library actions"))
                        .dropdown_menu_with_anchor(gpui::Corner::TopRight, move |menu: PopupMenu, _, _| {
                            let item = |label: &'static str, icon: &str, open: Open| {
                                let view = view.clone();
                                PopupMenuItem::new(label)
                                    .icon(ui::icon(icon))
                                    .on_click(move |_, window, cx| launch(&view, open.clone(), window, cx))
                            };
                            // Instances are browsed on the AWS page, which only the application's own library has.
                            let menu = if owned {
                                menu.item(item(tr("Browse AWS EC2"), "globe", Open::BrowseEc2)).separator()
                            } else {
                                menu
                            };
                            menu.item(item(tr("Import hosts and Groups"), "upload", Open::LibraryFiles))
                                .item(item(tr("Export hosts and Groups…"), "download", Open::ExportLibrary))
                                .item(item(tr("Choose a saved workspace…"), "download", Open::SavedWorkspaces))
                                .item(item(tr("New group"), "folder-plus", Open::NewGroup(None)))
                        }),
                ),
        )
    }

    pub(super) fn hosts_page(
        &self,
        entries: &Entries,
        query: &str,
        width: gpui::Pixels,
        compact: bool,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let shown = entries.visible_hosts(&self.scope, query);
        let visible: Vec<String> = shown.iter().map(|(_, host)| host.id.clone()).collect();
        let description = match &self.scope {
            Scope::NeedsAttention => Some(tr("Review connection settings and keys before connecting.").into()),
            Scope::Group(_) => Some(tr("Hosts directly in this group.").into()),
            _ => None,
        };
        let header = div().flex_none().px(rems(ui::PAGE_INSET)).pt(rems(1.1)).pb(rems(0.85)).child(ui::page_header_under(
            self.breadcrumb(entries, cx),
            self.scope_title(entries),
            Some(shown.len()),
            description,
            self.host_actions(entries, cx),
            cx,
        ));
        let show_path = !matches!(self.scope, Scope::Group(_) | Scope::Ungrouped);
        let body = if shown.is_empty() {
            self.hosts_empty(entries, !query.is_empty(), cx).into_any_element()
        } else {
            div()
                .grid()
                .grid_cols(columns(width, window.rem_size()))
                .gap(rems(CARD_GAP))
                .children(
                    shown
                        .into_iter()
                        .map(|(index, host)| self.host_card(index, host, show_path, entries.editable, cx)),
                )
                .into_any_element()
        };
        let subgroups = if let Scope::Group(parent) = &self.scope {
            let children = entries.groups.iter().filter(|g| g.parent.as_ref() == Some(parent));
            let mut row = div().flex().flex_wrap().gap(rems(0.5)).mb(rems(1.));
            let mut any = false;
            for group in children {
                any = true;
                let id = group.id.clone();
                let key = SharedString::from(format!("subgroup-{id}"));
                row = row.child(
                    ui::small_button(key, Some("folder"), format!("{} · {}", group.name, group.hosts))
                        .outline()
                        .max_w_full()
                        .on_click(cx.listener(move |this, _, window, cx| this.browse(Scope::Group(id.clone()), window, cx))),
                );
            }
            any.then_some(row)
        } else {
            None
        };
        let selection = self.selecting.then(|| self.selection_bar(visible, cx));
        // A move, tag or delete that was refused is said above the hosts, whether it came from a card's menu or from the
        // selection's actions.
        let refused = self.organize_error.clone().map(|error| {
            ui::alert(
                error,
                Some(
                    ui::small_button("dismiss-organize-error", None, tr("Dismiss"))
                        .ghost()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.organize_error = None;
                            cx.notify();
                        }))
                        .into_any_element(),
                ),
                cx,
            )
            .mb(rems(1.))
        });
        div()
            .size_full()
            .flex()
            .flex_col()
            .child(header)
            .child(self.host_toolbar(entries, compact, cx))
            .child(
                div()
                    .id("hosts-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.hosts_scroll)
                    .px(rems(ui::PAGE_INSET))
                    .pb(rems(2.))
                    .children(refused)
                    .children(subgroups)
                    .children(selection)
                    .child(body),
            )
            .children(self.selecting.then(|| self.collection_actions(cx)))
    }

    /// What the page says when it has no host to show, and what to do next.
    fn hosts_empty(&self, entries: &Entries, searched: bool, cx: &mut Context<Self>) -> Div {
        let (title, hint) = if searched {
            (tr("No matching hosts"), tr("Try another name, address, user, account or tag."))
        } else {
            match self.scope {
                Scope::Recent => (
                    tr("Your next connection starts here"),
                    tr("Open a connection and it will appear here for quick access."),
                ),
                Scope::NeedsAttention => (tr("All hosts are ready"), tr("There are no connection settings or keys to review.")),
                Scope::Group(_) => (
                    tr("No hosts directly in this group"),
                    tr("Add a host here or move one from All hosts."),
                ),
                _ => (tr("No hosts here yet"), tr("Add a server or bring your connections from an SSH config.")),
            }
        };
        let buttons = if searched {
            div().child(
                ui::button("empty-clear", None, tr("Clear search"))
                    .outline()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.search.update(cx, |input, cx| input.set_value("", window, cx));
                    })),
            )
        } else if matches!(self.scope, Scope::Recent | Scope::NeedsAttention) {
            div().child(
                ui::button("empty-browse", None, tr("Browse all hosts"))
                    .outline()
                    .on_click(cx.listener(|this, _, window, cx| this.browse(Scope::All, window, cx))),
            )
        } else {
            let mut row = div().flex().gap(rems(0.5));
            if entries.editable {
                row = row
                    .child(
                        ui::button("empty-new-host", Some("plus"), tr("New host"))
                            .primary()
                            .on_click(cx.listener(|this, _, window, cx| this.launch(this.new_host_action(), window, cx))),
                    )
                    .child(
                        ui::button("empty-import", None, tr("Import hosts and Groups"))
                            .outline()
                            .on_click(cx.listener(|this, _, window, cx| this.launch(Open::LibraryFiles, window, cx))),
                    );
            }
            row
        };
        ui::empty_state("server", title, hint, cx).child(buttons)
    }

    /// The line over the cards while several are being chosen.
    fn selection_bar(&self, visible: Vec<String>, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let primary = theme.primary;
        let link = |id: &'static str, label: &'static str| {
            div().id(id).cursor_pointer().text_color(primary).child(label)
        };
        div()
            .mb(rems(1.))
            .px(rems(0.8))
            .py(rems(0.65))
            .flex()
            .items_center()
            .gap(rems(0.8))
            .border_1()
            .border_color(theme.border)
            .rounded(rems(0.5))
            .bg(ui::selected(cx))
            .text_size(rems(0.8))
            .child(
                div()
                    // Growing keeps the row's gaps, which the layout drops beside an automatic margin.
                    .flex_grow()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(message("{0} selected", &[&self.checked.len()])),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.8))
                    .child(link("select-visible", tr("Select visible")).on_click(cx.listener(move |this, _, _, cx| {
                        this.checked = visible.iter().cloned().collect();
                        cx.notify();
                    })))
                    .child(link("select-clear", tr("Clear")).on_click(cx.listener(|this, _, _, cx| {
                        this.checked.clear();
                        cx.notify();
                    }))),
            )
    }

    /// The bar under the page that moves or tags the chosen hosts.
    fn collection_actions(&self, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let none = self.checked.is_empty();
        div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .px(rems(1.))
            .py(rems(0.75))
            .border_t_1()
            .border_color(theme.border)
            .bg(ui::mix(theme.muted, gpui::transparent_black(), 0.4))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(rems(0.5))
                    .child(
                        div()
                            // Not an automatic margin, beside which the layout drops the gaps between the buttons.
                            .flex_grow()
                            .text_size(rems(0.875))
                            .font_weight(FontWeight::MEDIUM)
                            .child(message("{0} selected", &[&self.checked.len()])),
                    )
                    .child(
                        ui::small_button("selected-move", None, tr("Move to group…"))
                            .outline()
                            .disabled(none)
                            .on_click(cx.listener(|this, _, window, cx| {
                                let ids = this.checked.iter().cloned().collect();
                                this.open_organize(ids, Kind::Move, window, cx)
                            })),
                    )
                    .child(
                        ui::small_button("selected-tag", None, tr("Add tag…"))
                            .outline()
                            .disabled(none)
                            .on_click(cx.listener(|this, _, window, cx| {
                                let ids = this.checked.iter().cloned().collect();
                                this.open_organize(ids, Kind::Tag, window, cx)
                            })),
                    )
                    .child(ui::small_button("selected-clear", None, tr("Clear")).ghost().on_click(cx.listener(
                        |this, _, _, cx| {
                            this.checked.clear();
                            cx.notify();
                        },
                    ))),
            )
    }

    /// Opens the dialog that moves, tags or deletes `ids`.
    pub(super) fn open_organize(&mut self, ids: Vec<String>, kind: Kind, window: &mut Window, cx: &mut Context<Self>) {
        let Some(entries) = self.entries.as_ref().filter(|rows| rows.editable && !ids.is_empty()) else {
            return;
        };
        let change = match kind {
            Kind::Move | Kind::MoveTo(_) => {
                let mut choices = vec![Destination { id: None, path: tr("Ungrouped").into() }];
                choices.extend(entries.groups.iter().map(|group| Destination {
                    id: Some(group.id.clone()),
                    path: group.path.clone().into(),
                }));
                let target = match kind {
                    Kind::MoveTo(id) => Some(id),
                    _ if ids.len() == 1 => entries.hosts.iter().find(|h| h.id == ids[0]).map(|h| h.group.clone()),
                    _ => None,
                };
                let selected = target.and_then(|id| choices.iter().position(|item| item.id == id)).map(IndexPath::new);
                let select = cx.new(|cx| {
                    SelectState::new(SearchableVec::new(choices), selected, window, cx).searchable(true)
                });
                window.focus(&select.focus_handle(cx));
                cx.subscribe(&select, |_, _, _: &gpui_component::select::SelectEvent<SearchableVec<Destination>>, cx| {
                    cx.notify();
                }).detach();
                Change::Move(select)
            }
            Kind::Tag => {
                let input = cx.new(|cx| InputState::new(window, cx));
                input.update(cx, |input, cx| input.focus(window, cx));
                cx.observe(&input, |_, _, cx| cx.notify()).detach();
                Change::Tag(input)
            }
            Kind::Delete => Change::Delete,
        };
        self.organize_error = None;
        self.organize = Some(Organize { change, ids, busy: false });
        cx.notify();
    }

    pub(super) fn close_organize(&mut self, cx: &mut Context<Self>) {
        if self.organize.as_ref().is_some_and(|dialog| !dialog.busy) {
            self.organize = None;
            cx.notify();
        }
    }

    /// Applies the dialog's change to its hosts one at a time from the library it was opened on, and stops at the first that
    /// fails, as the web interface does.
    fn apply_organize(&mut self, cx: &mut Context<Self>) {
        let Source::Owned { core, .. } = cx.global::<Windows>().source.clone() else {
            return;
        };
        let (Some(dialog), Some(snapshot)) =
            (self.organize.as_mut(), self.entries.as_ref().and_then(|rows| rows.snapshot.clone()))
        else {
            return;
        };
        if dialog.busy {
            return;
        }
        enum Plan {
            Move(Option<String>),
            Tag(String),
            Delete,
        }
        let plan = match &dialog.change {
            Change::Move(select) => {
                let Some(destination) = select.read(cx).selected_value() else { return };
                Plan::Move(destination.id.clone())
            }
            Change::Tag(input) => {
                let tag = input.read(cx).value().trim().to_owned();
                if tag.is_empty() {
                    return;
                }
                Plan::Tag(tag)
            }
            Change::Delete => Plan::Delete,
        };
        dialog.busy = true;
        let ids = dialog.ids.clone();
        let several = ids.len() > 1;
        let work = cx.background_executor().spawn(async move {
            let mut changed = 0;
            for id in &ids {
                let host = snapshot
                    .hosts
                    .iter()
                    .find(|host| &host.id == id)
                    .ok_or(tr("The selected hosts changed or are unavailable. Refresh and review the selection."))?;
                let result = match &plan {
                    Plan::Move(group) => {
                        if &host.group_id == group {
                            continue;
                        }
                        let target = match group {
                            Some(id) => Some(
                                snapshot
                                    .groups
                                    .entries
                                    .iter()
                                    .find(|entry| &entry.group.id == id)
                                    .ok_or(tr("The destination Group changed. Refresh the editor."))?,
                            ),
                            None => None,
                        };
                        core.move_host_to_group(host, target)
                    }
                    Plan::Tag(tag) => {
                        let mut details = host.details.clone();
                        if !details.tags.contains(tag) {
                            details.tags.push(tag.clone());
                        }
                        core.save_host_details(Some(host), &host.draft, &details, HostAuthentication::Keep)
                            .map(|_| ())
                    }
                    Plan::Delete => core.delete_host(host),
                };
                if let Err(error) = result {
                    let refusal = super::organize_refusal(&error);
                    return Err::<Vec<String>, String>(if several {
                        message("{0} changed, then {1} could not be. {2}", &[&changed, &host.draft.alias, &refusal])
                    } else {
                        refusal
                    });
                }
                changed += 1;
            }
            Ok(ids)
        });
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |this, cx| {
                // The reviewed change is closed either way, so that a write is never replayed.
                this.organize = None;
                match result {
                    Ok(done) => {
                        this.checked.retain(|id| !done.contains(id));
                        if this.checked.is_empty() {
                            this.selecting = false;
                        }
                    }
                    Err(error) => this.organize_error = Some(error),
                }
                this.refresh(cx);
            });
        })
        .detach();
        cx.notify();
    }

    /// The dialog that moves, tags or deletes hosts, over the whole window.
    pub(super) fn organize_dialog(&self, window: &Window, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let dialog = self.organize.as_ref()?;
        let theme = cx.theme();
        let hosts = self.entries.as_ref().map_or(&[][..], |rows| rows.hosts.as_slice());
        let host = hosts.iter().find(|host| host.id == dialog.ids[0]);
        let name = host.map_or("", |host| host.name.as_str());
        let several = dialog.ids.len() > 1;
        let (title, action) = match (&dialog.change, several) {
            (Change::Move(_), true) => (tr("Move selected hosts"), tr("Move hosts")),
            (Change::Move(_), false) => (tr("Move host"), tr("Move host")),
            (Change::Tag(_), true) => (tr("Add a tag to selected hosts"), tr("Apply")),
            (Change::Tag(_), false) => (tr("Add a tag"), tr("Apply")),
            (Change::Delete, _) => (tr("Delete host?"), tr("Delete host")),
        };
        let moving = matches!(dialog.change, Change::Move(_));
        let description: AnyElement = if several {
            div()
                .child(message("{0} hosts selected. Changes stop at the first error.", &[&dialog.ids.len()]))
                .into_any_element()
        } else if moving {
            let from = host.map_or(tr("Unavailable"), |h| if h.path.is_empty() { tr("Ungrouped") } else { &h.path });
            div()
                .child(div().truncate().font_weight(FontWeight::BOLD).text_color(theme.foreground)
                    .child(name.to_owned()))
                .child(div().truncate().child(message("From {0}", &[&from])))
                .into_any_element()
        } else {
            // Deleting asks what the host's editor asks, in the same words.
            let text = if matches!(dialog.change, Change::Delete) {
                let synced = self
                    .entries
                    .as_ref()
                    .and_then(|rows| rows.snapshot.as_ref())
                    .and_then(|snapshot| snapshot.hosts.iter().find(|host| dialog.ids.contains(&host.id)))
                    .is_some_and(|host| host.shared);
                super::delete_host_question(name, synced).1
            } else {
                message("{0} — add a tag to this saved host.", &[&name])
            };
            div()
                .child(
                    gpui::StyledText::new(text).with_highlights(
                        [(
                            0..name.len(),
                            gpui::HighlightStyle {
                                font_weight: Some(FontWeight::BOLD),
                                color: Some(theme.foreground),
                                ..Default::default()
                            },
                        )],
                    ),
                )
                .into_any_element()
        };
        let control: Option<AnyElement> = match &dialog.change {
            Change::Move(select) => Some(
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.5))
                    .text_size(rems(0.875))
                    .child(tr("Destination"))
                    .child(ui::field_size(
                        Select::new(select)
                            .placeholder(tr("Choose a group…"))
                            .search_placeholder(tr("Search group paths…"))
                            .disabled(dialog.busy),
                    ))
                    .child(ui::hint(tr("Current connection settings are kept as host overrides."), cx))
                    .into_any_element(),
            ),
            Change::Tag(input) => Some(ui::field_size(Input::new(input).disabled(dialog.busy)).into_any_element()),
            Change::Delete => None,
        };
        let incomplete = match &dialog.change {
            Change::Move(select) => select.read(cx).selected_value().is_none_or(|destination| {
                !hosts.iter().any(|host| dialog.ids.contains(&host.id) && host.group != destination.id)
            }),
            Change::Tag(input) => input.read(cx).value().trim().is_empty(),
            Change::Delete => false,
        };
        let busy = dialog.busy;
        let apply = ui::button("organize-apply", None, if busy { tr("Applying…") } else { action })
            .disabled(busy || incomplete)
            .on_click(cx.listener(|this, _, _, cx| this.apply_organize(cx)));
        let apply = if matches!(dialog.change, Change::Delete) { apply.danger() } else { apply.primary() };
        let card = plain_dialog(
            "organize-dialog",
            title,
            description,
            control,
            div()
                .child(
                    ui::button("organize-cancel", None, tr("Cancel"))
                        .outline()
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, _, cx| this.close_organize(cx))),
                )
                .child(apply),
            cx,
        );
        let view = cx.weak_entity();
        Some(ui::layer(
            "organize-layer",
            window,
            move |_, cx| {
                let _ = view.update(cx, |this, cx| this.close_organize(cx));
            },
            card,
        ))
    }
}

/// What a dialog over the Hosts page is opened for.
pub(super) enum Kind {
    Move,
    MoveTo(Option<String>),
    Tag,
    Delete,
}

/// A host card's menu: connect, edit, details, its address, and the changes that organise it.
fn host_menu(
    menu: PopupMenu,
    view: &WeakEntity<Connections>,
    id: &str,
    address: &str,
    ready: bool,
    routed: bool,
    editable: bool,
    cx: &App,
) -> PopupMenu {
    let on = |change: fn(&mut Connections, &str, &mut Window, &mut Context<Connections>)| {
        let (view, id) = (view.clone(), id.to_owned());
        move |_: &ClickEvent, window: &mut Window, cx: &mut App| {
            let _ = view.update(cx, |this, cx| change(this, &id, window, cx));
        }
    };
    let mut menu = menu
        .item(
            PopupMenuItem::new(tr("Connect"))
                .icon(ui::icon("arrow-up-right"))
                .disabled(!ready)
                .on_click(on(|this, id, window, cx| this.connect(id, true, false, window, cx))),
        )
        .item(
            PopupMenuItem::new(tr("Connect with tmux…"))
                .icon(ui::icon("square-terminal"))
                .disabled(!ready)
                .on_click(on(|this, id, window, cx| this.connect(id, true, true, window, cx))),
        )
        .item(
            PopupMenuItem::new(tr("Edit host…"))
                .icon(ui::icon("pencil"))
                .disabled(!editable)
                .on_click(on(|this, id, window, cx| this.launch(Open::EditHost(id.to_owned()), window, cx))),
        )
        .item(
            PopupMenuItem::new(tr("Duplicate host…"))
                .icon(ui::icon("copy-plus"))
                .disabled(!editable)
                .on_click(on(|this, id, window, cx| this.launch(Open::DuplicateHost(id.to_owned()), window, cx))),
        )
        .item(PopupMenuItem::new(tr("Connection details")).icon(ui::icon("info")).on_click(on(|this, id, _, cx| {
            this.selected = Some(id.to_owned());
            this.inspected = Some(id.to_owned());
            cx.notify();
        })));
    // A host with a route is reached through it, so its saved address is never dialled and there is none to copy.
    if !routed {
        let address = address.to_owned();
        menu = menu.item(
            PopupMenuItem::new(tr("Copy address"))
                .icon(ui::icon("copy"))
                .on_click(move |_, _, cx| cx.write_to_clipboard(gpui::ClipboardItem::new_string(address.clone()))),
        );
    }
    menu.separator()
        .item(
            PopupMenuItem::new(tr("Move to group…"))
                .icon(ui::icon("folder-input"))
                .disabled(!editable)
                .on_click(on(|this, id, window, cx| this.open_organize(vec![id.to_owned()], Kind::Move, window, cx))),
        )
        .item(
            PopupMenuItem::new(tr("Add tag…"))
                .icon(ui::icon("tag"))
                .disabled(!editable)
                .on_click(on(|this, id, window, cx| this.open_organize(vec![id.to_owned()], Kind::Tag, window, cx))),
        )
        .separator()
        .item(
            ui::danger_item(tr("Delete host…"), Some("trash-2"), !editable, cx)
                .on_click(on(|this, id, window, cx| this.open_organize(vec![id.to_owned()], Kind::Delete, window, cx))),
        )
}

fn launch(view: &WeakEntity<Connections>, open: Open, window: &mut Window, cx: &mut App) {
    let _ = view.update(cx, |this, cx| this.launch(open, window, cx));
}

#[derive(Clone)]
struct HostDrag {
    id: String,
    name: String,
}

impl Render for HostDrag {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        drag_label("server", &self.name, cx)
    }
}

/// A Group being dragged in the browse column, with the Groups it may be placed among.
#[derive(Clone)]
struct GroupDrag {
    id: String,
    name: String,
    siblings: Vec<String>,
}

impl Render for GroupDrag {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        drag_label("folder", &self.name, cx)
    }
}

fn drag_label(icon: &str, name: &str, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .px(rems(0.6))
        .py(rems(0.35))
        .flex()
        .items_center()
        .gap(rems(0.4))
        .rounded(rems(0.4))
        .border_1()
        .border_color(theme.border)
        .bg(theme.popover)
        .shadow_md()
        .text_size(rems(0.8))
        .font_weight(FontWeight::BOLD)
        .child(ui::icon(icon).size(rems(1.)).text_color(theme.primary))
        .child(name.to_owned())
}

impl Connections {
    /// Places the dragged Group where it was dropped: before `target` when it came from below, after it when from above.
    fn place_group(&mut self, drag: &GroupDrag, target: &str, cx: &mut Context<Self>) {
        let position = |id: &str| drag.siblings.iter().position(|sibling| sibling == id);
        let (Some(from), Some(to)) = (position(&drag.id), position(target)) else {
            return;
        };
        if from == to {
            return;
        }
        let (Source::Owned { core, .. }, Some(snapshot)) = (
            cx.global::<Windows>().source.clone(),
            self.entries.as_ref().and_then(|rows| rows.snapshot.clone()),
        ) else {
            return;
        };
        let Some(group) = snapshot.groups.entries.iter().find(|g| g.group.id == drag.id).cloned() else {
            return;
        };
        let target = target.to_owned();
        let work = cx
            .background_executor()
            .spawn(async move { core.place_group(&snapshot.groups, &group, &target, from < to) });
        cx.spawn(async move |view, cx| {
            let result = work.await;
            let _ = view.update(cx, |this, cx| {
                if let Err(error) = result {
                    this.error = Some(error);
                }
                this.refresh(cx);
            });
        })
        .detach();
    }
}

/// Lists the Groups by name again, dropping the order they were given.
fn sort_groups(view: &WeakEntity<Connections>, cx: &mut App) {
    let Some(this) = view.upgrade() else {
        return;
    };
    let (Source::Owned { core, .. }, Some(snapshot)) = (
        cx.global::<Windows>().source.clone(),
        this.read(cx).entries.as_ref().and_then(|rows| rows.snapshot.clone()),
    ) else {
        return;
    };
    let work = cx.background_executor().spawn(async move { core.sort_groups_by_name(&snapshot.groups) });
    let view = view.clone();
    cx.spawn(async move |cx| {
        let result = work.await;
        let _ = view.update(cx, |this, cx| {
            if let Err(error) = result {
                this.error = Some(error);
            }
            this.refresh(cx);
        });
    })
    .detach();
}

/// A small button beside a heading of the browse column.
fn heading_button(id: &'static str, icon: &str, tooltip: &'static str) -> Button {
    Button::new(id)
        .ghost()
        .size(rems(1.75))
        .icon(ui::icon(icon).size(rems(0.875)))
        .tooltip(tooltip)
}

/// What a section of the browse column says when it has nothing to list.
/// A row of the browse column without a count, as the web interface's Recent is: an icon and a name. It is
/// [`ui::collection_item`] without the count.
fn uncounted_item(id: &'static str, icon_name: &str, label: &'static str, chosen: bool, cx: &App) -> gpui::Stateful<Div> {
    let theme = cx.theme();
    let hover = theme.accent;
    let foreground = if chosen { theme.primary } else { theme.foreground };
    div()
        .id(id)
        .px(rems(0.55))
        .py(rems(0.45))
        .flex()
        .items_center()
        .gap(rems(0.55))
        .rounded(rems(0.4))
        .cursor_pointer()
        .text_size(rems(0.8))
        .text_color(foreground)
        .when(chosen, |row| row.bg(ui::selected(cx)))
        .when(!chosen, |row| row.hover(move |row| row.bg(hover)))
        .child(ui::icon(icon_name).text_color(foreground))
        .child(div().flex_1().min_w_0().truncate().child(label))
}

fn collection_empty(text: &'static str, cx: &App) -> Div {
    div()
        .px(rems(0.6))
        .py(rems(0.4))
        .text_size(rems(0.75))
        .text_color(cx.theme().muted_foreground)
        .child(text)
}

/// As many columns as fit cards of the least width in `width` of page.
fn columns(width: gpui::Pixels, rem: gpui::Pixels) -> u16 {
    let available = width - rem * (2. * ui::PAGE_INSET);
    let (card, gap) = (rem * CARD_MIN, rem * CARD_GAP);
    (((available + gap) / (card + gap)).floor() as u16).max(1)
}

/// A dialog that asks one thing, as the web interface's plain dialog is drawn: a title, a line on what it does, its control,
/// and its buttons on a band at the bottom.
fn plain_dialog(
    id: &'static str,
    title: &'static str,
    description: AnyElement,
    control: Option<AnyElement>,
    buttons: Div,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    ui::dialog(
        id,
        DIALOG_WIDTH,
        [
            div()
                .flex()
                .flex_col()
                .gap(rems(1.))
                .p(rems(1.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(rems(0.5))
                        .child(div().text_size(rems(1.)).line_height(relative(1.)).font_weight(FontWeight::MEDIUM).child(title))
                        .child(div().text_size(rems(0.875)).text_color(theme.muted_foreground).child(description)),
                )
                .children(control)
                .into_any_element(),
            buttons
                .flex()
                .justify_end()
                .gap(rems(0.5))
                .p(rems(1.))
                .border_t_1()
                .border_color(theme.border)
                .bg(ui::mix(theme.muted, gpui::transparent_black(), 0.5))
                .into_any_element(),
        ],
        cx,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_details_follow_the_selected_host_and_the_details_button_opens_and_closes_them() {
        // Selecting a host does not open details, and details that are open change to the host selected.
        assert_eq!(details_following(None, "web-1"), None);
        assert_eq!(details_following(Some("web-1"), "web-2").as_deref(), Some("web-2"));
        assert_eq!(details_following(Some("web-1"), "web-1").as_deref(), Some("web-1"));
        // The button opens a host's details, replaces another host's, and closes its own.
        assert_eq!(details_toggled(None, "web-1").as_deref(), Some("web-1"));
        assert_eq!(details_toggled(Some("web-2"), "web-1").as_deref(), Some("web-1"));
        assert_eq!(details_toggled(Some("web-1"), "web-1"), None);
    }

    #[test]
    fn a_page_holds_as_many_card_columns_as_fit_and_never_none() {
        let rem = px(15.);
        // Two cards of 18 rem and their gap need 549 px between the page's insets.
        assert_eq!(columns(px(48. + 549.), rem), 2);
        assert_eq!(columns(px(48. + 548.), rem), 1);
        assert_eq!(columns(px(200.), rem), 1);
        assert_eq!(columns(px(48. + 3. * 270. + 2. * 9.), rem), 3);
    }
}
