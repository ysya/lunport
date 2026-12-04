//! The explorer beside the console, as the web workspace's database explorer: its heading and filter, then every saved database the
//! console opens. A database whose console is open in the Workspace unfolds into its SQL Console, its schema refresh and its schema;
//! pressing one without a console opens its console in a tab of its own. The consoles of a Workspace share one filter and one set of
//! open databases, as the web workspace's single explorer does, and each console's schema tree keeps its own folds.
//!
//! Only the rows in sight are drawn, each at the place the rows above it leave, so a schema of thousands of tables stays quick to
//! draw and to filter.
use super::{
    format,
    tree::{Owner, Row, TRUNCATED},
    *,
};
use crate::{
    ui,
    workspace::{Content, Workspace},
};
use gpui::{
    AnyElement, App, Div, ElementId, FontWeight, Pixels, SharedString, WeakEntity, px,
};
use gpui_component::{
    Disableable,
    input::{Input, InputEvent},
};
use lunport_service::desktop_core::database_editor::{DatabaseKind, DatabaseNetwork};

const HOST_UNAVAILABLE: &str = "Host unavailable";
/// The characters of a note's line: as many as the explorer's width holds at its text size.
const NOTE_CHARS: usize = 30;

/// A saved database the explorer lists.
#[derive(Clone)]
pub(super) struct Listing {
    pub(super) id: String,
    pub(super) name: String,
    environment: DatabaseEnvironment,
    cloud: bool,
    /// It is reached through a host the library no longer has.
    route_unavailable: bool,
}

pub(super) enum Listed {
    Loading,
    Ready(Vec<Listing>),
    Failed(String),
}

/// What the explorers of a Workspace's consoles share.
pub(in crate::workspace) struct Explorer {
    pub(super) filter: Entity<InputState>,
    /// The databases shown open.
    expanded: HashSet<String>,
    /// The databases whose matches are folded while a filter is typed; cleared when the filter changes.
    collapsed_matches: HashSet<String>,
    pub(super) listed: Listed,
}

impl Explorer {
    pub(super) fn new(database: &str, window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            filter: cx.new(|cx| InputState::new(window, cx).placeholder("Filter…")),
            expanded: HashSet::from([database.to_owned()]),
            collapsed_matches: HashSet::new(),
            listed: Listed::Loading,
        }
    }
}

/// What a console asks of the Workspace from its explorer.
pub(in crate::workspace) enum ExplorerRequest {
    /// Open a console of the saved database with this id, in a tab of its own.
    Open(String),
    /// Show the tab with this id.
    Show(usize),
}

impl gpui::EventEmitter<ExplorerRequest> for SqlConsole {}

/// The saved databases a console opens, in the library's order: every Cloud SQL instance and PostgreSQL server that is not removed.
pub(super) fn read_listing(core: &Arc<DesktopCore>) -> Result<Vec<Listing>, String> {
    let views = core.sql().database_views()?;
    let hosts: HashSet<String> = core
        .snapshot()
        .map(|snapshot| snapshot.hosts.into_iter().map(|host| host.id).collect())
        .unwrap_or_default();
    Ok(views
        .into_iter()
        .filter(|view| {
            !view.removed && matches!(view.database.kind(), DatabaseKind::CloudSql | DatabaseKind::Postgres)
        })
        .map(|view| {
            let through = (view.database.network == DatabaseNetwork::Private)
                .then_some(view.database.via_host.as_ref())
                .flatten();
            Listing {
                route_unavailable: through.is_some_and(|host| !hosts.contains(host)),
                cloud: view.database.kind() == DatabaseKind::CloudSql,
                id: view.database.id,
                name: view.database.name,
                environment: view.environment,
            }
        })
        .collect())
}

/// A database of the explorer and the console that shows it, if one is open.
struct Source {
    listing: Listing,
    owner: Option<Owner>,
}

/// One row of the explorer.
enum Item {
    Source(usize),
    /// A database's SQL Console and schema refresh.
    Actions(usize),
    /// A note of a database, or of the whole explorer, a line of it each; `inset` puts it under a database.
    Note { line: SharedString, alert: bool, inset: bool, first: bool, last: bool },
    Tree(usize, Row),
}

impl SqlConsole {
    /// Takes its place in a Workspace: the explorer its other consoles share, if it has any, and the Workspace that opens and shows
    /// the consoles it lists.
    pub(in crate::workspace) fn join(
        &mut self,
        workspace: WeakEntity<Workspace>,
        shared: Option<Entity<Explorer>>,
        cx: &mut Context<Self>,
    ) {
        self.workspace = Some(workspace);
        if let Some(shared) = shared {
            self.explorer = shared;
            self.watch_explorer(cx);
        }
        let database = self.database.clone();
        self.explorer.update(cx, |explorer, _| {
            explorer.collapsed_matches.remove(&database);
            explorer.expanded.insert(database);
        });
    }

    /// The explorer this console shares with the Workspace's other consoles.
    pub(in crate::workspace) fn shared_explorer(&self) -> Entity<Explorer> {
        self.explorer.clone()
    }

    pub(super) fn watch_explorer(&mut self, cx: &mut Context<Self>) {
        let filter = self.explorer.read(cx).filter.clone();
        self.explorer_watch = vec![
            cx.observe(&self.explorer, |_, _, cx| cx.notify()),
            cx.subscribe(&filter, |this, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    this.filter_folded.clear();
                    this.explorer.update(cx, |explorer, cx| {
                        explorer.collapsed_matches.clear();
                        cx.notify();
                    });
                }
            }),
        ];
    }

    /// Reads the saved databases again, as each open of the session does.
    pub(super) fn refresh_listing(&self, cx: &mut Context<Self>) {
        let core = self.core.clone();
        let read = cx.background_executor().spawn(async move { read_listing(&core) });
        let explorer = self.explorer.downgrade();
        cx.spawn(async move |_, cx| {
            let listed = match read.await {
                Ok(listing) => Listed::Ready(listing),
                Err(error) => Listed::Failed(error),
            };
            let _ = explorer.update(cx, |explorer, cx| {
                explorer.listed = listed;
                cx.notify();
            });
        })
        .detach();
    }

    /// The other consoles of the Workspace, each with its tab, the first of each database.
    fn peers(&self, own: gpui::EntityId, cx: &App) -> Vec<(usize, Entity<SqlConsole>)> {
        let Some(workspace) = self.workspace.as_ref().and_then(WeakEntity::upgrade) else {
            return Vec::new();
        };
        let mut seen = HashSet::from([self.database.clone()]);
        workspace
            .read(cx)
            .tabs
            .iter()
            .filter_map(|tab| match &tab.content {
                Content::Console(view) if view.entity_id() != own => {
                    seen.insert(view.read(cx).database.clone()).then(|| (tab.id, view.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// The console `owner` names: this one, which is being drawn and so cannot be read through its entity, or another.
    fn view_of<'a>(&'a self, owner: &Owner, cx: &'a App) -> &'a SqlConsole {
        if owner.tab.is_none() { self } else { owner.console.read(cx) }
    }

    /// This console's database as the explorer lists it when the library does not.
    fn own_listing(&self) -> Listing {
        Listing {
            id: self.database.clone(),
            name: self.record.as_ref().map_or_else(|| "Database".to_owned(), |r| r.database.name.clone()),
            environment: self.record.as_ref().map_or(DatabaseEnvironment::Prod, |r| r.environment),
            cloud: self.record.as_ref().is_none_or(|r| r.database.kind() == DatabaseKind::CloudSql),
            route_unavailable: false,
        }
    }

    /// The databases the explorer lists: each saved one in the library's order, then the database of each open console the library
    /// no longer lists.
    fn sources(&self, cx: &mut Context<Self>) -> Vec<Source> {
        let mut sources: Vec<Source> = match &self.explorer.read(cx).listed {
            Listed::Ready(listing) => listing
                .iter()
                .cloned()
                .map(|listing| Source { listing, owner: None })
                .collect(),
            _ => Vec::new(),
        };
        let mut consoles = vec![(None, cx.entity())];
        consoles.extend(self.peers(cx.entity_id(), cx).into_iter().map(|(tab, view)| (Some(tab), view)));
        for (tab, console) in consoles {
            // This console is the one being drawn, so it is read as itself rather than through its entity.
            let view = if tab.is_none() { self } else { console.read(cx) };
            let owner = Owner {
                ready: view.phase == Phase::Ready,
                table: view.table.as_ref().map(|table| (table.schema.clone(), table.relation.clone())),
                console: console.clone(),
                tab,
            };
            match sources.iter_mut().find(|source| source.listing.id == view.database) {
                Some(source) => source.owner = Some(owner),
                None => {
                    let listing = view.own_listing();
                    sources.push(Source { listing, owner: Some(owner) });
                }
            }
        }
        sources
    }

    /// What a press on a database's row does. One that cannot be reached does nothing; while a filter is typed, one whose console is
    /// open folds or unfolds its matches; otherwise it opens or closes, and opening one without a console opens its console.
    fn toggle_source(&mut self, id: &str, has_console: bool, unavailable: bool, open: bool, filtering: bool, cx: &mut Context<Self>) {
        if unavailable {
            return;
        }
        if has_console && filtering {
            self.explorer.update(cx, |explorer, cx| {
                if open {
                    explorer.collapsed_matches.insert(id.to_owned());
                } else {
                    explorer.collapsed_matches.remove(id);
                }
                cx.notify();
            });
            return;
        }
        if !open && !has_console {
            cx.emit(ExplorerRequest::Open(id.to_owned()));
        }
        self.explorer.update(cx, |explorer, cx| {
            if open {
                explorer.expanded.remove(id);
            } else {
                explorer.expanded.insert(id.to_owned());
            }
            cx.notify();
        });
    }

    /// The notes under a database whose console is open: what it waits for, or what went wrong.
    fn source_notes(console: &SqlConsole) -> Vec<(String, bool)> {
        let mut notes = Vec::new();
        match console.phase {
            Phase::Connecting => notes.push(("Connecting…".to_owned(), false)),
            Phase::Closed | Phase::Password | Phase::LockConfirmation if !console.status.is_empty() => {
                notes.push((format::block(&console.status, None), true))
            }
            _ => {}
        }
        if let Some(error) = &console.schema_error {
            notes.push((format::block(error, None), true));
        }
        if console.schema.as_ref().is_some_and(|tree| tree.truncated) {
            notes.push((TRUNCATED.to_owned(), false));
        }
        let open = matches!(console.phase, Phase::Ready | Phase::Running | Phase::Schema);
        if open && console.schema_error.is_none() {
            match &console.schema {
                None => notes.push(("Loading schema…".to_owned(), false)),
                Some(tree) if tree.schemas.is_empty() => notes.push(("No schemas found.".to_owned(), false)),
                _ => {}
            }
        }
        notes
    }

    pub(super) fn explorer_panel(&self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (muted, border, sidebar, card, input) =
            (theme.muted_foreground, theme.border, theme.sidebar, theme.group_box, theme.input);
        let explorer = self.explorer.read(cx);
        let filter = explorer.filter.clone();
        let terms: Vec<String> =
            filter.read(cx).value().to_lowercase().split_whitespace().map(str::to_owned).collect();
        let filtering = !terms.is_empty();
        let (expanded, collapsed) = (explorer.expanded.clone(), explorer.collapsed_matches.clone());
        let (loading, failed) = match &explorer.listed {
            Listed::Loading => (true, None),
            Listed::Ready(_) => (false, None),
            Listed::Failed(error) => (false, Some(error.clone())),
        };
        let tools = div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(rems(0.4))
            .p(rems(0.533333))
            .border_b_1()
            .border_color(border)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .pl(rems(0.4))
                    .child(
                        div()
                            .text_size(rems(0.8))
                            .line_height(rems(1.2))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(muted)
                            .child("Databases"),
                    )
                    .child(
                        ui::icon_button("collapse-databases", "list-collapse", "Collapse all")
                            .size(rems(1.866667))
                            .text_color(muted)
                            .on_click(cx.listener(|this, _, window, cx| {
                                let filter = this.explorer.read(cx).filter.clone();
                                filter.update(cx, |filter, cx| filter.set_value("", window, cx));
                                this.explorer.update(cx, |explorer, cx| {
                                    explorer.expanded.clear();
                                    explorer.collapsed_matches.clear();
                                    cx.notify();
                                });
                            })),
                    ),
            )
            .child(
                Input::new(&filter)
                    .h(rems(1.866667))
                    .text_size(rems(0.8))
                    .bg(card)
                    .border_color(input)
                    .prefix(ui::icon("search").size(rems(0.875)).text_color(muted)),
            );

        let sources = self.sources(cx);
        let mut items = Vec::new();
        if let Some(error) = &failed {
            push_note(&mut items, &format::block(error, None), true, false);
        }
        if loading && sources.is_empty() {
            push_note(&mut items, "Loading databases…", false, false);
        }
        if !loading && failed.is_none() && sources.is_empty() {
            push_note(&mut items, "No databases saved.", false, false);
        }
        let mut any_visible = false;
        for (index, source) in sources.iter().enumerate() {
            let console = source.owner.as_ref().map(|owner| self.view_of(owner, cx));
            let rows = console.map(|console| console.tree_rows(&terms)).unwrap_or_default();
            let source_matches = {
                let haystack = source_text(&source.listing).to_lowercase();
                terms.iter().all(|term| haystack.contains(term.as_str()))
            };
            let visible = !filtering || !rows.is_empty() || source_matches;
            if !visible {
                continue;
            }
            any_visible = true;
            items.push(Item::Source(index));
            let open = console.is_some()
                && if filtering { !collapsed.contains(&source.listing.id) } else { expanded.contains(&source.listing.id) };
            let Some(console) = console.filter(|_| open) else {
                continue;
            };
            items.push(Item::Actions(index));
            for (text, alert) in Self::source_notes(console) {
                push_note(&mut items, &text, alert, true);
            }
            items.extend(rows.into_iter().map(|row| Item::Tree(index, row)));
        }
        if filtering && !sources.is_empty() && !any_visible {
            push_note(&mut items, "No matching objects.", false, false);
        }

        // Each row's height, as the web explorer's rows measure, and where it starts.
        let rem = window.rem_size();
        let height = |item: &Item| -> Pixels {
            match item {
                Item::Source(index) => {
                    let unavailable = sources[*index].owner.is_none() && sources[*index].listing.route_unavailable;
                    let gap = if *index == 0 { px(0.) } else { px(2.) };
                    gap + rems(if unavailable { 2.75 } else { 1.933333 }).to_pixels(rem)
                }
                Item::Actions(_) => rems(1.866667).to_pixels(rem),
                Item::Note { inset, first, last, .. } => {
                    let pad = if *inset { px(4.) } else { px(0.) };
                    rems(1.2).to_pixels(rem)
                        + if *first { pad } else { px(0.) }
                        + if *last { pad } else { px(0.) }
                }
                Item::Tree(..) => rems(tree::ROW_HEIGHT).to_pixels(rem),
            }
        };
        let heights: Vec<Pixels> = items.iter().map(height).collect();
        let mut tops = Vec::with_capacity(items.len());
        let mut total = px(0.);
        for item_height in &heights {
            tops.push(total);
            total += *item_height;
        }
        let viewport = self.explorer_scroll.bounds().size.height;
        let viewport = if viewport > px(0.) { viewport } else { px(2000.) };
        let top = (-self.explorer_scroll.offset().y).clamp(px(0.), (total - viewport).max(px(0.)));
        let (from, to) = (top - px(200.), top + viewport + px(200.));
        let me = cx.weak_entity();
        let mut shown = Vec::new();
        for (index, item) in items.iter().enumerate() {
            let (start, end) = (tops[index], tops[index] + heights[index]);
            if end < from || start > to {
                continue;
            }
            let element = self.explorer_item(index, item, &sources, filtering, &expanded, &collapsed, &me, cx);
            shown.push(div().absolute().top(start).left_0().right_0().h(heights[index]).child(element));
        }
        let list = div()
            .id("sql-explorer-tree")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.explorer_scroll)
            .child(div().relative().mt(px(5.)).mb(px(8.)).mx(px(8.)).h(total).children(shown));

        div()
            .w(rems(15.5))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .border_r_1()
            .border_color(border)
            .bg(sidebar)
            .text_size(rems(0.833333))
            .line_height(rems(1.25))
            .child(tools)
            .child(list)
    }

    #[allow(clippy::too_many_arguments)]
    fn explorer_item(
        &self,
        index: usize,
        item: &Item,
        sources: &[Source],
        filtering: bool,
        expanded: &HashSet<String>,
        collapsed: &HashSet<String>,
        me: &WeakEntity<SqlConsole>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = cx.theme();
        let (muted, danger, hover, active) =
            (theme.muted_foreground, theme.danger, theme.sidebar_accent, theme.sidebar_primary);
        match item {
            Item::Note { line, alert, inset, first, last } => div()
                .size_full()
                .flex()
                .when(*inset, |note| note.pl(rems(0.8)))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .px(px(4.))
                        .when(*inset && *first, |note| note.pt(px(4.)))
                        .when(*inset && *last, |note| note.pb(px(4.)))
                        .truncate()
                        .text_size(rems(0.8))
                        .line_height(rems(1.2))
                        .text_color(if *alert { danger } else { muted })
                        .child(line.clone()),
                )
                .into_any_element(),
            Item::Source(at) => {
                let source = &sources[*at];
                let listing = &source.listing;
                let has_console = source.owner.is_some();
                let unavailable = !has_console && listing.route_unavailable;
                let open = has_console
                    && if filtering { !collapsed.contains(&listing.id) } else { expanded.contains(&listing.id) };
                let own = source.owner.as_ref().is_some_and(|owner| owner.tab.is_none());
                let connecting = source
                    .owner
                    .as_ref()
                    .is_some_and(|owner| self.view_of(owner, cx).phase == Phase::Connecting);
                let id = listing.id.clone();
                let name = format::line(&listing.name, tree::NAME_CHARS);
                div()
                    .size_full()
                    .when(*at > 0, |row| row.pt(px(2.)))
                    .child(
                        div()
                            .id(ElementId::NamedInteger("explorer-source".into(), index as u64))
                            .size_full()
                            .px(px(6.))
                            .flex()
                            .items_center()
                            .gap(px(5.))
                            .rounded(px(5.))
                            .when(own, |row| row.text_color(active))
                            .when(open, |row| row.font_weight(FontWeight::MEDIUM))
                            .when(!unavailable, |row| row.cursor_pointer().hover(move |row| row.bg(hover)))
                            .child(ui::icon(if open { "chevron-down" } else { "chevron-right" }).size(rems(0.75)).flex_none())
                            .child(
                                ui::icon(match (connecting, listing.cloud) {
                                    (true, _) => "loader-circle",
                                    (false, true) => "cloud",
                                    (false, false) => "database",
                                })
                                .size(rems(0.875))
                                .flex_none(),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .child(div().truncate().when(unavailable, |name| name.opacity(0.55)).child(name))
                                    .when(unavailable, |label| {
                                        label.child(
                                            div()
                                                .truncate()
                                                .text_size(rems(0.733333))
                                                .line_height(rems(1.1))
                                                .text_color(muted)
                                                .font_weight(FontWeight::NORMAL)
                                                .child(HOST_UNAVAILABLE),
                                        )
                                    }),
                            )
                            .child(super::toolbar::environment_label(listing.environment, cx))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.toggle_source(&id, has_console, unavailable, open, filtering, cx)
                            })),
                    )
                    .into_any_element()
            }
            Item::Actions(at) => {
                let Some(owner) = sources[*at].owner.as_ref() else {
                    return div().into_any_element();
                };
                let ready = owner.ready;
                let (console, tab, shower, redraw) = (owner.console.clone(), owner.tab, me.clone(), me.clone());
                let refresh = owner.console.clone();
                div()
                    .size_full()
                    .pl(rems(0.8))
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .child(
                        div()
                            .id(ElementId::NamedInteger("open-sql-editor".into(), index as u64))
                            .flex_1()
                            .min_w_0()
                            .h(rems(tree::ROW_HEIGHT))
                            .px(px(6.))
                            .flex()
                            .items_center()
                            .gap(px(5.))
                            .rounded(px(5.))
                            .cursor_pointer()
                            .hover(move |row| row.bg(hover))
                            .child(ui::icon("square-terminal").size(rems(0.875)).flex_none())
                            .child("SQL Console")
                            .on_click(move |_, window, cx| {
                                if let Some(tab) = tab {
                                    let _ = shower.update(cx, |_, cx| cx.emit(ExplorerRequest::Show(tab)));
                                }
                                console.update(cx, |this, cx| this.show_sql_editor(window, cx));
                            }),
                    )
                    .child(
                        ui::icon_button(
                            ElementId::NamedInteger("refresh-schema".into(), index as u64),
                            "rotate-cw",
                            "Refresh schema",
                        )
                        .size(rems(1.866667))
                        // Dimmed while the session is not open, as a disabled web button is.
                        .text_color(if ready { muted } else { muted.opacity(0.5) })
                        .disabled(!ready)
                        .on_click(move |_, _, cx| {
                            refresh.update(cx, |this, cx| this.read_schema(cx));
                            let _ = redraw.update(cx, |_, cx| cx.notify());
                        }),
                    )
                    .into_any_element()
            }
            Item::Tree(at, row) => match sources[*at].owner.as_ref() {
                Some(owner) => div()
                    .size_full()
                    .pl(rems(0.8))
                    .flex()
                    .child(tree::tree_row(index, row, owner, me, filtering, cx))
                    .into_any_element(),
                None => div().into_any_element(),
            },
        }
    }
}

/// What a filter reads of a database: its name, its kind and its environment.
fn source_text(listing: &Listing) -> String {
    let environment = match listing.environment {
        DatabaseEnvironment::Prod => "prod",
        DatabaseEnvironment::Staging => "staging",
        DatabaseEnvironment::Dev => "dev",
    };
    let kind = if listing.cloud { DatabaseKind::CloudSql } else { DatabaseKind::Postgres };
    format!("{} {} {environment}", listing.name, crate::workspace::kind_label(kind))
}

/// Adds `text` as notes of a line each, broken between words where a line of the explorer ends.
fn push_note(items: &mut Vec<Item>, text: &str, alert: bool, inset: bool) {
    let mut lines = Vec::new();
    for paragraph in text.lines() {
        let mut line = String::new();
        for word in paragraph.split_whitespace() {
            if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > NOTE_CHARS {
                lines.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        lines.push(line);
    }
    let count = lines.len();
    items.extend(lines.into_iter().enumerate().map(|(index, line)| Item::Note {
        line: line.into(),
        alert,
        inset,
        first: index == 0,
        last: index + 1 == count,
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_breaks_between_words_where_a_line_ends() {
        let mut items = Vec::new();
        push_note(&mut items, "Lunport shows the first 5,000 tables and views.", false, true);
        let lines: Vec<_> = items
            .iter()
            .map(|item| match item {
                Item::Note { line, first, last, .. } => (line.to_string(), *first, *last),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(
            lines,
            [
                ("Lunport shows the first 5,000".to_owned(), true, false),
                ("tables and views.".to_owned(), false, true),
            ]
        );
    }
}
