//! Quick connect, as the web interface's Workspace window offers it: a list over the window of the open sessions and databases,
//! the hosts connected to last and every other host, the saved databases and a few commands, narrowed by what is typed. Enter
//! opens the chosen row, Shift Enter opens a host with tmux, Command or Control Enter edits it, and Alt Enter opens SSH below
//! the database tab in front.
use crate::i18n::{message, tr};
mod score;

use super::*;
use crate::ui;
use gpui::{FontWeight, KeyDownEvent, ScrollHandle, Subscription, rems};
use gpui_component::{
    ActiveTheme,
    input::{Input, InputEvent, InputState},
};
use lunport_service::desktop_core::{recent::TmuxWorkspace, sql::ports::DatabaseEnvironment};
use std::collections::{HashMap, HashSet};

/// How many hosts Recent lists before All hosts lists the rest.
const RECENT: usize = 5;
/// The palette's width and its list's greatest height, as the web interface's command dialog has them.
const WIDTH: f32 = 24.;
const LIST_HEIGHT: f32 = 18.;

/// The open palette: what is typed, the row chosen, and when the recent connections were last connected to.
pub(super) struct Palette {
    input: Entity<InputState>,
    chosen: usize,
    recent: HashMap<String, u64>,
    recent_tmux: HashMap<String, TmuxWorkspace>,
    scroll: ScrollHandle,
    _events: Subscription,
}

/// What a row of the palette opens.
#[derive(Clone)]
enum Choice {
    /// An open terminal or tmux tab, with the saved host it is on.
    Session(usize, Option<String>),
    /// An open database tab.
    Database(usize),
    /// A saved host, and whether it has what a connection needs.
    Host(String, bool),
    RecentTmux(String, TmuxWorkspace),
    /// A saved database whose console opens.
    SavedDatabase(String),
    /// A host opened in a terminal below the database tab in front.
    Below(String),
    NewHost,
    Settings,
    AiAccess,
}

/// What a row shows at its end.
enum Trailing {
    None,
    Text(String),
    Environment(DatabaseEnvironment),
}

struct Row {
    choice: Choice,
    icon: Option<&'static str>,
    title: String,
    /// The address under the title, in the terminal's font.
    detail: Option<String>,
    trailing: Trailing,
    /// The words a search matches.
    text: String,
}

/// A saved host as the palette lists it.
struct HostRow {
    id: String,
    name: String,
    address: String,
    ready: bool,
    readiness: String,
    text: String,
}

fn environment_word(environment: Option<DatabaseEnvironment>) -> &'static str {
    match environment {
        Some(DatabaseEnvironment::Prod) => "prod",
        Some(DatabaseEnvironment::Staging) => "staging",
        Some(DatabaseEnvironment::Dev) => "dev",
        None => "",
    }
}

/// The user a saved host signs in as: its own, or its Group's when it leaves that to the Group.
pub(super) fn effective_user(host: &lunport_service::desktop_core::EditableHost) -> &str {
    match &host.inherited {
        Some(inherited) if host.inherits_user => &inherited.user,
        _ => &host.draft.user,
    }
}

impl Workspace {
    pub(super) fn has_active_session(&self) -> bool {
        self.tab(self.layout.active).is_some_and(|tab| matches!(
            tab.content,
            Content::Shell(_) | Content::Tmux(_) | Content::Database(_) | Content::Console(_) | Content::ConsoleTable { .. }
        ))
    }

    /// Opens the palette over the window, or puts the keyboard back in it when it is open.
    pub(crate) fn open_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(palette) = &self.palette {
            palette.input.update(cx, |input, cx| input.focus(window, cx));
            return;
        }
        let input = cx.new(|cx| crate::i18n::input("Search hosts, databases, or open sessions…", window, cx));
        input.update(cx, |input, cx| input.focus(window, cx));
        let events = cx.subscribe(&input, |this, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change)
                && let Some(palette) = this.palette.as_mut()
            {
                palette.chosen = 0;
                palette.scroll.scroll_to_item(0);
                cx.notify();
            }
        });
        let palette_id = input.entity_id();
        self.palette = Some(Palette {
            input,
            chosen: 0,
            recent: HashMap::new(),
            recent_tmux: HashMap::new(),
            scroll: ScrollHandle::new(),
            _events: events,
        });
        #[cfg(debug_assertions)]
        let previewing = self.previewing;
        #[cfg(not(debug_assertions))]
        let previewing = false;
        // A preview makes its recent connections up in memory.
        if let Source::Owned { core, .. } = &self.source
            && !previewing
        {
            let core = core.clone();
            let read = cx.background_executor().spawn(async move {
                (core.recent_connections().unwrap_or_default(), core.recent_tmux_workspaces().unwrap_or_default())
            });
            cx.spawn(async move |this, cx| {
                let (recent, recent_tmux) = read.await;
                let _ = this.update(cx, |this, cx| {
                    if let Some(palette) = this.palette.as_mut().filter(|palette| palette.input.entity_id() == palette_id) {
                        palette.recent = recent;
                        palette.recent_tmux = recent_tmux;
                        cx.notify();
                    }
                });
            })
            .detach();
        }
        cx.notify();
    }

    /// Opens the palette with `query` typed and `recent` as the recent connections, as a preview shows it.
    #[cfg(debug_assertions)]
    pub(super) fn preview_palette(&mut self, query: &str, recent: &[(&str, u64)], window: &mut Window, cx: &mut Context<Self>) {
        self.open_palette(window, cx);
        if let Some(palette) = self.palette.as_mut() {
            palette.recent = recent.iter().map(|(id, at)| ((*id).to_owned(), *at)).collect();
            let input = palette.input.clone();
            let query = query.to_owned();
            input.update(cx, |input, cx| input.set_value(query, window, cx));
        }
    }

    #[cfg(debug_assertions)]
    pub(super) fn preview_recent_tmux(&mut self, host: &str, saved: TmuxWorkspace, cx: &mut Context<Self>) {
        if let Some(palette) = self.palette.as_mut() {
            palette.recent_tmux.insert(host.to_owned(), saved);
            cx.notify();
        }
    }

    pub(super) fn close_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.palette.take().is_some() {
            self.focus_tab(self.layout.active, window, cx);
            cx.notify();
        }
    }

    /// The saved hosts as the palette lists them, by name.
    fn palette_hosts(&self) -> Vec<HostRow> {
        let mut hosts: Vec<HostRow> = match &self.records {
            Some(snapshot) => {
                let names: HashMap<&str, (&str, Option<&str>)> = snapshot
                    .groups
                    .entries
                    .iter()
                    .map(|g| (g.group.id.as_str(), (g.group.payload.name.as_str(), g.group.payload.parent_id.as_deref())))
                    .collect();
                snapshot
                    .hosts
                    .iter()
                    .map(|host| {
                        // The Groups it is in, which a search finds it by too.
                        let mut groups = Vec::new();
                        let mut next = host.group_id.as_deref();
                        while let Some((name, parent)) = next.and_then(|id| names.get(id)) {
                            if groups.len() > names.len() {
                                break;
                            }
                            groups.push(*name);
                            next = *parent;
                        }
                        groups.reverse();
                        let user = effective_user(host);
                        let address = format!("{user}@{}:{}", host.effective_address, host.effective_port);
                        HostRow {
                            text: format!(
                                "{} {} {} {user} {} {} {} {}",
                                host.draft.alias,
                                host.draft.hostname,
                                host.effective_address,
                                host.effective_port,
                                host.details.tags.join(" "),
                                groups.join(" / "),
                                host.id
                            ),
                            id: host.id.clone(),
                            name: host.draft.alias.clone(),
                            address,
                            ready: host.ready,
                            readiness: host.readiness.to_owned(),
                        }
                    })
                    .collect()
            }
            None => self
                .library
                .hosts()
                .iter()
                .map(|host| HostRow {
                    id: host.id.clone(),
                    name: host.name.clone(),
                    address: host.address.clone(),
                    ready: true,
                    readiness: tr("Ready").into(),
                    text: format!("{} {}", host.name, host.address),
                })
                .collect(),
        };
        hosts.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        hosts
    }

    /// Whether the tab in front is a database, which a terminal can open below.
    fn database_in_front(&self) -> bool {
        matches!(
            self.tab(self.layout.active).map(|tab| &tab.content),
            Some(Content::Database(_) | Content::Console(_))
        )
    }

    /// The palette's groups in their order, each with the rows that match `query`.
    fn palette_groups(&self, palette: &Palette, query: &str, cx: &App) -> Vec<(&'static str, Vec<Row>)> {
        let hosts = self.palette_hosts();
        let host_row = |host: &HostRow| Row {
            choice: Choice::Host(host.id.clone(), host.ready),
            icon: Some("server"),
            title: host.name.clone(),
            detail: Some(host.address.clone()),
            trailing: Trailing::Text(if host.ready { tr("Connect").into() } else { message("Edit · {0}", &[&tr(&host.readiness)]) }),
            text: host.text.clone(),
        };
        let mut sessions = Vec::new();
        // Connect reuses a live shell. A tmux tab on the same host is a different destination.
        let mut open_shells = HashSet::new();
        let mut consoles = Vec::new();
        let mut console_ids = HashSet::new();
        for tab in &self.tabs {
            match &tab.content {
                Content::Shell(shell) if !shell.ended => {
                    open_shells.insert(shell.host_id.as_str());
                    let address = self.address(Some(&shell.host_id));
                    let host_text = hosts.iter().find(|h| h.id == shell.host_id).map(|h| h.text.clone()).unwrap_or_default();
                    sessions.push(Row {
                        choice: Choice::Session(tab.id, Some(shell.host_id.clone())),
                        icon: Some("terminal"),
                        title: tab.name.clone(),
                        text: format!("{} {address} SSH {host_text}", tab.name),
                        detail: Some(address),
                        trailing: Trailing::Text(if shell.port.ready.get() { tr("Switch") } else { tr("Switch · Connecting…") }.into()),
                    });
                }
                Content::Tmux(view) if !view.read(cx).ended() => {
                    let read = view.read(cx);
                    let host = read.host_id().map(str::to_owned);
                    let address = self.address(host.as_deref());
                    let label = Self::tab_label(tab, cx);
                    let host_text = host
                        .as_ref()
                        .and_then(|id| hosts.iter().find(|h| &h.id == id))
                        .map(|h| h.text.clone())
                        .unwrap_or_default();
                    sessions.push(Row {
                        choice: Choice::Session(tab.id, host),
                        icon: Some("square-terminal"),
                        title: label.clone(),
                        text: format!("{label} {address} SSH tmux {host_text}"),
                        detail: Some(address),
                        trailing: Trailing::Text(if read.connecting() { tr("Switch · Connecting…") } else { tr("Switch") }.into()),
                    });
                }
                Content::Database(_) | Content::Console(_) => {
                    let database_id = match &tab.content {
                        Content::Database(id) => id.as_str(),
                        Content::Console(view) if !view.read(cx).is_closed() => view.read(cx).database_id(),
                        _ => continue,
                    };
                    console_ids.insert(database_id);
                    let environment = self.database_environment(&tab.content, cx);
                    let target = self.library.databases().iter().find(|db| db.id == database_id)
                        .map(|db| db.target.as_str()).unwrap_or_default();
                    consoles.push(Row {
                        choice: Choice::Database(tab.id),
                        icon: Some("database"),
                        title: tab.name.clone(),
                        detail: Some(tr("Switch").into()),
                        trailing: environment.map_or(Trailing::None, Trailing::Environment),
                        text: format!("{} {target} {} {database_id}", tab.name, environment_word(environment)),
                    });
                }
                _ => {}
            }
        }
        // An incomplete host still offers Edit alongside its existing sessions.
        let show_host = |host: &HostRow| !host.ready || !open_shells.contains(host.id.as_str());
        let recent_ids = lunport_service::desktop_core::recent::ordered(
            &palette.recent,
            hosts.iter().filter(|host| show_host(host)).map(|host| host.id.as_str()),
        );
        let recent: Vec<Row> = recent_ids
            .iter()
            .take(RECENT)
            .filter_map(|id| hosts.iter().find(|host| host.id == *id))
            .map(host_row)
            .collect();
        let mut workspaces: Vec<_> = hosts.iter().filter(|host| host.ready)
            .filter_map(|host| palette.recent_tmux.get(&host.id).map(|workspace| (host, workspace)))
            .filter(|(host, saved)| !self.tabs.iter().any(|tab| {
                matches!(&tab.content, Content::Tmux(view) if view.read(cx).matches_workspace(&host.id, saved))
            }))
            .collect();
        workspaces.sort_by(|a, b| b.1.updated_at.cmp(&a.1.updated_at));
        let recent_tmux = workspaces.into_iter().map(|(host, workspace)| {
            let title = format!("{} / {}", host.name, workspace.session.name.escape_debug());
            Row {
                choice: Choice::RecentTmux(host.id.clone(), workspace.clone()),
                icon: Some("square-terminal"),
                text: format!("{title} tmux {}", host.text),
                title,
                detail: None,
                trailing: Trailing::Text(tr("Resume").into()),
            }
        }).collect();
        let shown: Vec<&str> = recent_ids.iter().take(RECENT).copied().collect();
        let others: Vec<Row> = hosts.iter()
            .filter(|host| show_host(host) && !shown.contains(&host.id.as_str()))
            .map(host_row).collect();
        let saved: Vec<Row> = self
            .library
            .databases()
            .iter()
            .filter(|db| db.supports_console && !console_ids.contains(db.id.as_str()))
            .map(|db| Row {
                choice: Choice::SavedDatabase(db.id.clone()),
                icon: Some("database"),
                title: db.name.clone(),
                detail: Some(tr("Open console").into()),
                trailing: db.environment.map_or(Trailing::None, Trailing::Environment),
                text: format!("{} {} {} {}", db.name, db.target, environment_word(db.environment), db.id),
            })
            .collect();
        let below: Vec<Row> = if self.database_in_front() && !query.trim().is_empty() {
            hosts
                .iter()
                .filter(|host| host.ready)
                .map(|host| Row {
                    choice: Choice::Below(host.id.clone()),
                    icon: Some("panel-bottom"),
                    title: message("Open {0} below", &[&host.name]),
                    detail: None,
                    trailing: Trailing::None,
                    text: message("Open {0} below · {1}", &[&host.name, &host.text]),
                })
                .collect()
        } else {
            Vec::new()
        };
        // A command is found by its title and by `also`, other words people look for it by.
        let command = |choice: Choice, title: &str, also: &str| Row {
            choice,
            icon: None,
            title: title.into(),
            detail: None,
            trailing: Trailing::None,
            text: format!("{title} {also}"),
        };
        let commands = vec![
            command(Choice::NewHost, tr("New host"), ""),
            command(Choice::Settings, tr("Settings"), ""),
            command(Choice::AiAccess, tr("AI access"), "MCP"),
        ];
        let mut groups = [
            (tr("Open SSH sessions"), sessions),
            (tr("Open databases"), consoles),
            (tr("Recent"), recent),
            (tr("Recent tmux workspaces"), recent_tmux),
            (tr("Hosts"), others),
            (tr("Saved databases"), saved),
            (tr("Open below the database"), below),
            (tr("Workspace"), commands),
        ]
        .into_iter()
        .filter_map(|(heading, rows)| {
            let mut ranked: Vec<_> = rows
                .into_iter()
                .filter_map(|row| {
                    let rank = score::command_score(&row.text, query);
                    (rank > 0.0).then_some((rank, row))
                })
                .collect();
            if !query.is_empty() {
                ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
            }
            let best = ranked.first()?.0;
            Some((best, heading, ranked.into_iter().map(|(_, row)| row).collect()))
        })
        .collect::<Vec<_>>();
        if !query.is_empty() {
            groups.sort_by(|a, b| b.0.total_cmp(&a.0));
        }
        groups.into_iter().map(|(_, heading, rows)| (heading, rows)).collect()
    }

    /// The rows in the order the keyboard moves through them.
    fn palette_rows(&self, cx: &App) -> Vec<Row> {
        let Some(palette) = &self.palette else {
            return Vec::new();
        };
        let query = palette.input.read(cx).value();
        self.palette_groups(palette, &query, cx).into_iter().flat_map(|(_, rows)| rows).collect()
    }

    /// Two open tabs are distinct destinations, even when both reuse one saved host.
    pub(super) fn smoke_open_shells(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_palette(window, cx);
        assert!(self.palette_hosts().iter().any(|host| host.id == "web-1" && host.ready));
        self.palette.as_mut().unwrap().recent.insert("web-1".into(), 1);
        let rows = self.palette_rows(cx);
        let sessions = rows.iter().filter(|row| matches!(&row.choice, Choice::Session(_, Some(id)) if id == "web-1"));
        assert_eq!(sessions.count(), 2);
        assert!(!rows.iter().any(|row| matches!(&row.choice, Choice::Host(id, _) if id == "web-1")));
        self.close_palette(window, cx);
    }

    /// The keys the palette answers before its search field sees them.
    fn palette_key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let key = &event.keystroke;
        let command_key = key.modifiers.control && !key.modifiers.platform && !key.modifiers.alt && !key.modifiers.shift;
        let direction = match key.key.as_str() {
            "up" => Some(false),
            "down" => Some(true),
            "k" | "p" if command_key => Some(false),
            "j" | "n" if command_key => Some(true),
            _ => None,
        };
        let count = self.palette_rows(cx).len();
        let Some(palette) = self.palette.as_mut() else {
            return;
        };
        match key.key.as_str() {
            "escape" => {
                cx.stop_propagation();
                self.close_palette(window, cx);
            }
            _ if let Some(down) = direction => {
                cx.stop_propagation();
                if count == 0 {
                    return;
                }
                palette.chosen = if down {
                    (palette.chosen + 1).min(count - 1)
                } else {
                    palette.chosen.saturating_sub(1)
                };
                // The list's children are the groups' headings and rows: the row's place counts the headings before it.
                let chosen = palette.chosen;
                let place = self.palette_place(chosen, cx);
                if let Some(palette) = self.palette.as_ref() {
                    palette.scroll.scroll_to_item(place);
                }
                cx.notify();
            }
            "enter" => {
                cx.stop_propagation();
                let chosen = palette.chosen;
                let mods = key.modifiers;
                let edit = mods.platform || mods.control;
                let tmux = mods.shift && !mods.alt && !edit;
                let below = mods.alt && !mods.shift && !edit;
                if let Some(row) = self.palette_rows(cx).into_iter().nth(chosen) {
                    self.palette_choose(row.choice, edit, tmux, below, window, cx);
                }
            }
            _ => {}
        }
    }

    /// The place among the list's children of the row at `chosen`.
    fn palette_place(&self, chosen: usize, cx: &App) -> usize {
        let Some(palette) = &self.palette else {
            return 0;
        };
        let query = palette.input.read(cx).value();
        let mut place = 0;
        let mut left = chosen;
        for (_, rows) in self.palette_groups(palette, &query, cx) {
            place += 1;
            if left < rows.len() {
                return place + left;
            }
            left -= rows.len();
            place += rows.len();
        }
        place
    }

    /// Opens what `choice` names, the way the keys held asked for it.
    fn palette_choose(&mut self, choice: Choice, edit: bool, tmux: bool, below: bool, window: &mut Window, cx: &mut Context<Self>) {
        let can_dock = self.database_in_front();
        let ready = |this: &Self, id: &str| this.palette_hosts().iter().any(|host| host.id == id && host.ready);
        match choice {
            // Command or Control Enter edits the host of a host or session row in the library window's drawer.
            Choice::Host(id, _) | Choice::RecentTmux(id, _) | Choice::Session(_, Some(id)) if edit => {
                self.close_palette(window, cx);
                crate::connections::open_in_library(crate::connections::Open::EditHost(id), cx);
            }
            Choice::Session(tab, _) if below && can_dock => {
                self.close_palette(window, cx);
                self.dock(tab, window, cx);
            }
            Choice::Host(id, true) | Choice::RecentTmux(id, _) if below && can_dock => {
                self.close_palette(window, cx);
                self.open_below(&id, window, cx);
            }
            Choice::Host(id, true) if tmux => {
                self.close_palette(window, cx);
                self.open_tmux(&id, window, cx);
            }
            // Shift Enter on a terminal's row opens tmux on its host; a tmux tab is only chosen.
            Choice::Session(tab, Some(id))
                if tmux && ready(self, &id) && !matches!(self.tab(tab).map(|t| &t.content), Some(Content::Tmux(_))) =>
            {
                self.close_palette(window, cx);
                self.open_tmux(&id, window, cx);
            }
            Choice::Session(tab, _) | Choice::Database(tab) => {
                self.close_palette(window, cx);
                self.select(tab, window, cx);
            }
            Choice::Host(id, true) => {
                self.close_palette(window, cx);
                self.connect_host(&id, false, window, cx);
            }
            // A host that cannot connect yet opens in its editor.
            Choice::Host(id, false) => {
                self.close_palette(window, cx);
                crate::connections::open_in_library(crate::connections::Open::EditHost(id), cx);
            }
            Choice::RecentTmux(id, saved) => {
                self.close_palette(window, cx);
                if ready(self, &id) {
                    self.resume_tmux(&id, saved, window, cx);
                }
            }
            Choice::SavedDatabase(id) => {
                self.close_palette(window, cx);
                self.show_console(&id, window, cx);
            }
            Choice::Below(id) => {
                self.close_palette(window, cx);
                self.open_below(&id, window, cx);
            }
            Choice::NewHost => {
                self.close_palette(window, cx);
                crate::connections::open_in_library(crate::connections::Open::NewHost, cx);
            }
            Choice::Settings => {
                self.close_palette(window, cx);
                crate::settings::open(cx);
            }
            Choice::AiAccess => {
                self.close_palette(window, cx);
                crate::settings::open_ai_access(cx);
            }
        }
    }

    /// A shell on the host, docked below the database tab in front: the one already open on it, or a new one.
    fn open_below(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let database = self.layout.active;
        self.connect_host(id, false, window, cx);
        let shell = self.layout.active;
        if shell != database && matches!(self.tab(shell).map(|t| &t.content), Some(Content::Shell(_))) {
            self.select(database, window, cx);
            self.dock(shell, window, cx);
        }
    }

    /// The palette over the window, while it is open.
    pub(super) fn palette_layer(&self, window: &Window, cx: &mut Context<Self>) -> Option<gpui::AnyElement> {
        let palette = self.palette.as_ref()?;
        let theme = cx.theme().clone();
        let query = palette.input.read(cx).value();
        let groups = self.palette_groups(palette, &query, cx);
        let count: usize = groups.iter().map(|(_, rows)| rows.len()).sum();
        let chosen = palette.chosen.min(count.saturating_sub(1));
        let mut list = div()
            .id("palette-list")
            .track_scroll(&palette.scroll)
            .max_h(rems(LIST_HEIGHT))
            .overflow_y_scroll()
            .flex()
            .flex_col();
        let mut index = 0;
        for (heading, rows) in groups {
            // A group's padding and the next one's stand between two groups.
            let first = index == 0;
            list = list.child(
                div()
                    .flex_none()
                    .px(rems(0.75))
                    .pt(rems(if first { 0.625 } else { 0.875 }))
                    .pb(rems(0.375))
                    .text_size(rems(0.75))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme.muted_foreground)
                    .child(heading),
            );
            for row in rows {
                let at = index;
                index += 1;
                let selected = at == chosen;
                let choice = row.choice.clone();
                let trailing = match row.trailing {
                    Trailing::None => None,
                    Trailing::Text(text) => Some(
                        div().flex_none().text_size(rems(0.75)).text_color(theme.muted_foreground).child(text).into_any_element(),
                    ),
                    Trailing::Environment(environment) => Some(
                        crate::connections::environment_badge(environment, cx).flex_none().into_any_element(),
                    ),
                };
                let title = div().truncate().font_weight(FontWeight::MEDIUM).child(row.title);
                list = list.child(
                    div()
                        .id(("palette-row", at))
                        .flex_none()
                        .mx(rems(0.25))
                        .flex()
                        .items_center()
                        .gap(rems(0.5))
                        .px(rems(0.5))
                        .py(rems(0.375))
                        .rounded(rems(0.5))
                        .text_size(rems(0.875))
                        .when(selected, |row| row.bg(theme.muted))
                        .on_mouse_move(cx.listener(move |this, _, _, cx| {
                            if let Some(palette) = this.palette.as_mut().filter(|p| p.chosen != at) {
                                palette.chosen = at;
                                cx.notify();
                            }
                        }))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.palette_choose(choice.clone(), false, false, false, window, cx)
                        }))
                        .children(row.icon.map(|name| {
                            ui::icon(name)
                                .size(rems(1.))
                                .flex_none()
                                .text_color(if selected { theme.foreground } else { theme.muted_foreground })
                        }))
                        .child(match row.detail {
                            Some(detail) => div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .child(title)
                                .child(
                                    div()
                                        .truncate()
                                        .font_family(ui::mono(cx))
                                        .text_size(rems(0.75))
                                        .text_color(theme.muted_foreground)
                                        .child(detail),
                                ),
                            None => div().flex_1().min_w_0().child(title.font_weight(FontWeight::NORMAL)),
                        })
                        .children(trailing)
                        // The space the web interface keeps at a row's end for its check mark.
                        .child(div().flex_none().w(rems(1.))),
                );
            }
        }
        list = list.child(div().flex_none().h(rems(0.25)));
        if count == 0 {
            list = list.child(
                div()
                    .py(rems(1.5))
                    .text_center()
                    .text_size(rems(0.875))
                    .child(tr("No matching connections or commands.")),
            );
        }
        let kbd = |key: &'static str| div().font_family(ui::mono(cx)).child(key);
        let hint = |keys: [&'static str; 2], words: &'static str| {
            div().flex().items_center().gap(rems(0.25)).child(kbd(keys[0])).child("+").child(kbd(keys[1])).child(words)
        };
        let mut footer = div()
            .flex()
            .flex_wrap()
            .gap_x(rems(1.))
            .px(rems(0.75))
            .py(rems(0.5))
            .border_t_1()
            .border_color(theme.border)
            .text_size(rems(0.75))
            .text_color(theme.muted_foreground)
            .child(hint(["Shift", "Enter"], tr("to connect with tmux")));
        if self.database_in_front() {
            footer = footer.child(hint(["Alt", "Enter"], tr("to open SSH below")));
        }
        let box_ = div()
            .id("quick-connect")
            .w(rems(WIDTH))
            .max_w_full()
            .flex()
            .flex_col()
            .p(rems(0.25))
            .overflow_hidden()
            .border_1()
            .border_color(ui::mix(theme.foreground, gpui::transparent_black(), 0.1))
            .rounded(rems(0.7))
            .bg(theme.popover)
            .text_color(theme.popover_foreground)
            .shadow_lg()
            .on_click(|_, _, cx| cx.stop_propagation())
            .capture_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| this.palette_key(event, window, cx)))
            .child(
                div().p(rems(0.25)).pb_0().child(
                    Input::new(&palette.input)
                        .h(rems(2.))
                        .text_size(rems(0.875))
                        .rounded(rems(0.5))
                        .border_color(ui::mix(theme.input, gpui::transparent_black(), 0.3))
                        .bg(ui::mix(theme.input, gpui::transparent_black(), 0.3))
                        .prefix(ui::icon("search").size(rems(1.)).text_color(ui::mix(theme.foreground, gpui::transparent_black(), 0.5))),
                ),
            )
            .child(div().pt(rems(0.25)).child(list))
            .child(footer);
        let view = cx.entity().downgrade();
        // The web interface's command dialog stands a third of the way down the window, not in its middle.
        let top = window.viewport_size().height / 3.;
        Some(
            ui::layer_with_scrim(
                "palette-layer",
                window,
                0.1,
                move |window, cx| {
                    let _ = view.update(cx, |this, cx| this.close_palette(window, cx));
                },
                div().size_full().pt(top).px(rems(1.)).flex().flex_col().items_center().child(box_),
            )
            .into_any_element(),
        )
    }
}
