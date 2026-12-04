//! A console's schema tree as the explorer lists it: the schema, its Tables, Views and Functions, and a relation's columns. Only open
//! branches are listed, one row each.
use super::{explorer::ExplorerRequest, format, *};
use crate::ui;
use gpui::{AnyElement, App, Div, ElementId, FontWeight, Stateful, WeakEntity, px};
use gpui_component::button::{Button, ButtonVariants};
use lunport_service::desktop_core::sql::RelationKind;

/// What the explorer says when the schema was cut short.
pub(super) const TRUNCATED: &str = "Lunport shows the first 5,000 tables and views.";
/// The height of a row of the tree, in rems: the web explorer's 24.75 pixels.
pub(super) const ROW_HEIGHT: f32 = 1.65;
pub(super) const NAME_CHARS: usize = 200;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Group {
    Tables,
    Views,
    Functions,
}

impl Group {
    const ALL: [Group; 3] = [Group::Tables, Group::Views, Group::Functions];

    fn name(self) -> &'static str {
        match self {
            Group::Tables => "Tables",
            Group::Views => "Views",
            Group::Functions => "Functions",
        }
    }

    fn of(kind: RelationKind) -> Group {
        if matches!(kind, RelationKind::View | RelationKind::MaterializedView) {
            Group::Views
        } else {
            Group::Tables
        }
    }
}

fn schema_key(schema: &str) -> String {
    format!("schema\0{schema}")
}

fn group_key(schema: &str, group: Group) -> String {
    format!("group\0{schema}\0{}", group.name())
}

fn relation_key(schema: &str, relation: &str) -> String {
    format!("relation\0{schema}\0{relation}")
}

/// What shows open at first: the `public` schema, or the first one, with its tables.
pub(super) fn first_open(tree: &SchemaTree) -> HashSet<String> {
    let first = tree
        .schemas
        .iter()
        .find(|schema| schema.name == "public")
        .or(tree.schemas.first());
    first
        .map(|schema| {
            HashSet::from([schema_key(&schema.name), group_key(&schema.name, Group::Tables)])
        })
        .unwrap_or_default()
}

/// One row of the schema tree.
pub(super) enum Row {
    Schema { key: String, name: String, open: bool },
    Group { key: String, group: Group, count: usize, open: bool },
    Relation { key: String, schema: String, name: String, open: bool },
    Column { name: String, type_name: String, primary_key: bool },
    Function { name: String, arguments: String },
}

/// The console a branch of the explorer shows: this one, or another of the Workspace with its tab.
pub(super) struct Owner {
    pub(super) console: Entity<SqlConsole>,
    /// The tab of another console; none for the console the explorer is drawn in.
    pub(super) tab: Option<usize>,
    /// Whether the console can run a statement now.
    pub(super) ready: bool,
    /// The table the console shows, if it shows one.
    pub(super) table: Option<(String, String)>,
}

impl SqlConsole {
    /// What a filter reads of the database itself: its name, its kind and its environment.
    fn source_text(&self) -> String {
        self.record.as_ref().map_or_else(String::new, |record| {
            let environment = match record.environment {
                DatabaseEnvironment::Prod => "prod",
                DatabaseEnvironment::Staging => "staging",
                DatabaseEnvironment::Dev => "dev",
            };
            format!(
                "{} {} {environment}",
                record.database.name,
                crate::workspace::kind_label(record.database.kind())
            )
        })
    }

    /// The rows of the open branches, or of the branches whose objects match every word of the filter.
    pub(super) fn tree_rows(&self, terms: &[String]) -> Vec<Row> {
        let Some(tree) = &self.schema else {
            return Vec::new();
        };
        let filtering = !terms.is_empty();
        let context = self.source_text();
        let shown = self.tree_open.clone().unwrap_or_else(|| first_open(tree));
        let branch_open = |key: &str| {
            if filtering {
                !self.filter_folded.contains(key)
            } else {
                shown.contains(key)
            }
        };
        let mut rows = Vec::new();
        for schema in &tree.schemas {
            let matches = |object: &str| {
                let haystack = format!("{context} {}.{object}", schema.name).to_lowercase();
                terms.iter().all(|term| haystack.contains(term.as_str()))
            };
            let relations: Vec<_> = schema
                .relations
                .iter()
                .filter(|relation| !filtering || matches(&relation.name))
                .collect();
            let functions: Vec<_> = schema
                .functions
                .iter()
                .filter(|function| !filtering || matches(&function.name))
                .collect();
            if filtering && relations.is_empty() && functions.is_empty() && !matches("") {
                continue;
            }
            let key = schema_key(&schema.name);
            let open = branch_open(&key);
            rows.push(Row::Schema {
                key,
                name: schema.name.clone(),
                open,
            });
            if !open {
                continue;
            }
            for group in Group::ALL {
                let count = match group {
                    Group::Functions => functions.len(),
                    _ => relations.iter().filter(|r| Group::of(r.kind) == group).count(),
                };
                if count == 0 {
                    continue;
                }
                let key = group_key(&schema.name, group);
                let open = branch_open(&key);
                rows.push(Row::Group {
                    key,
                    group,
                    count,
                    open,
                });
                if !open {
                    continue;
                }
                if group == Group::Functions {
                    rows.extend(functions.iter().map(|function| Row::Function {
                        name: function.name.clone(),
                        arguments: function.arguments.clone(),
                    }));
                    continue;
                }
                for relation in relations.iter().filter(|r| Group::of(r.kind) == group) {
                    let key = relation_key(&schema.name, &relation.name);
                    let open = shown.contains(&key);
                    rows.push(Row::Relation {
                        key,
                        schema: schema.name.clone(),
                        name: relation.name.clone(),
                        open,
                    });
                    if open {
                        rows.extend(relation.columns.iter().map(|column| Row::Column {
                            name: column.name.clone(),
                            type_name: column.type_name.clone(),
                            primary_key: column.primary_key,
                        }));
                    }
                }
            }
        }
        rows
    }

    /// Opens or closes a schema or a group: among the filter's matches while one is typed, in the tree otherwise.
    pub(super) fn toggle_branch(&mut self, key: &str, filtering: bool, cx: &mut Context<Self>) {
        if filtering {
            if !self.filter_folded.remove(key) {
                self.filter_folded.insert(key.to_owned());
            }
        } else {
            self.toggle_open(key);
        }
        cx.notify();
    }

    pub(super) fn toggle_open(&mut self, key: &str) {
        let Some(tree) = &self.schema else { return };
        let open = self.tree_open.get_or_insert_with(|| first_open(tree));
        if !open.remove(key) {
            open.insert(key.to_owned());
        }
    }
}

/// A row that opens or closes what is under it, indented `indent` rems.
fn toggle_row(id: impl Into<ElementId>, indent: f32, open: bool, cx: &App) -> Stateful<Div> {
    let hover = cx.theme().sidebar_accent;
    div()
        .id(id)
        .h(rems(ROW_HEIGHT))
        .flex_1()
        .min_w_0()
        .ml(rems(indent))
        .px(px(6.))
        .flex()
        .items_center()
        .gap(px(5.))
        .rounded(px(5.))
        .cursor_pointer()
        .hover(move |row| row.bg(hover))
        .when(open, |row| row.font_weight(FontWeight::MEDIUM))
        .child(ui::icon(if open { "chevron-down" } else { "chevron-right" }).size(rems(0.75)).flex_none())
}

/// A row of `owner`'s schema tree at `index` of the explorer. A press changes that console; one on a table of another console
/// shows that console's tab first. The explorer the row is drawn in, `me`, draws again after a change to another console.
pub(super) fn tree_row(
    index: usize,
    row: &Row,
    owner: &Owner,
    me: &WeakEntity<SqlConsole>,
    filtering: bool,
    cx: &App,
) -> AnyElement {
    let theme = cx.theme();
    let (muted, hover, mono) = (theme.muted_foreground, theme.sidebar_accent, ui::mono(cx));
    let (primary, sidebar) = (theme.sidebar_primary, theme.sidebar);
    let name = |text: &str| div().flex_1().min_w_0().truncate().child(format::line(text, NAME_CHARS));
    let id = |kind: &'static str| ElementId::NamedInteger(kind.into(), index as u64);
    let (console, shower, me) = (owner.console.clone(), me.clone(), me.clone());
    let redraw = move |cx: &mut App| {
        let _ = me.update(cx, |_, cx| cx.notify());
    };
    match row {
        Row::Schema { key, name: label, open } => {
            let key = key.clone();
            toggle_row(id("schema-branch"), 0., *open, cx)
                .child(ui::icon("folder").size(rems(0.875)).flex_none())
                .child(name(label))
                .on_click(move |_, _, cx| {
                    console.update(cx, |this, cx| this.toggle_branch(&key, filtering, cx));
                    redraw(cx);
                })
                .into_any_element()
        }
        Row::Group { key, group, count, open } => {
            let key = key.clone();
            toggle_row(id("schema-group"), 0.666667, *open, cx)
                .child(div().flex_1().min_w_0().truncate().child(group.name()))
                .child(
                    div()
                        .flex_none()
                        .text_size(rems(0.766667))
                        .text_color(muted)
                        .font_weight(FontWeight::NORMAL)
                        .child(format::count(*count as u64)),
                )
                .on_click(move |_, _, cx| {
                    console.update(cx, |this, cx| this.toggle_branch(&key, filtering, cx));
                    redraw(cx);
                })
                .into_any_element()
        }
        Row::Relation { key, schema, name: label, open } => {
            let key = key.clone();
            let (schema, relation) = (schema.clone(), label.clone());
            // The table the console in sight shows is marked, as the web explorer marks the table of the active tab.
            let active = owner.tab.is_none()
                && owner.table.as_ref().is_some_and(|(s, r)| s == &schema && r == &relation);
            let tab = owner.tab;
            let browse = console.clone();
            let toggle = (console.clone(), redraw.clone());
            div()
                .h(rems(ROW_HEIGHT))
                .flex_1()
                .min_w_0()
                .ml(rems(1.333333))
                .flex()
                .items_center()
                .gap(px(2.))
                .rounded(px(5.))
                .when(active, |row| row.bg(ui::mix(primary, sidebar, 0.12)).text_color(primary))
                .when(!active, |row| row.hover(move |row| row.bg(hover)))
                .child(
                    Button::new(id("relation-columns"))
                        .ghost()
                        .size(rems(1.6))
                        .icon(ui::icon(if *open { "chevron-down" } else { "chevron-right" }).size(rems(0.75)))
                        .on_click(move |_, _, cx| {
                            toggle.0.update(cx, |this, cx| {
                                this.toggle_open(&key);
                                cx.notify();
                            });
                            (toggle.1)(cx);
                        }),
                )
                .child(
                    div()
                        .id(id("browse-relation"))
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .pr(px(4.))
                        .flex()
                        .items_center()
                        .gap(px(5.))
                        .when(owner.ready, |row| row.cursor_pointer())
                        .child(ui::icon("table-2").size(rems(0.875)).flex_none())
                        .child(name(label))
                        .on_click(move |_, window, cx| {
                            if browse.read(cx).phase != Phase::Ready {
                                return;
                            }
                            if let Some(tab) = tab {
                                let _ = shower.update(cx, |_, cx| cx.emit(ExplorerRequest::Show(tab)));
                            }
                            browse.update(cx, |this, cx| this.browse(&schema, &relation, window, cx));
                        }),
                )
                .into_any_element()
        }
        Row::Column { name: label, type_name, primary_key } => div()
            .h(rems(ROW_HEIGHT))
            .flex_1()
            .min_w_0()
            .ml(rems(2.266667))
            .px(px(6.))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .text_size(rems(0.8))
            .child(name(label))
            .child(
                div()
                    .flex_none()
                    .max_w(relative(0.5))
                    .truncate()
                    .font_family(mono)
                    .text_size(rems(0.766667))
                    .text_color(muted)
                    .child(format!(
                        "{}{}",
                        format::line(type_name, NAME_CHARS),
                        if *primary_key { " · PK" } else { "" }
                    )),
            )
            .into_any_element(),
        Row::Function { name: label, arguments } => div()
            .h(rems(ROW_HEIGHT))
            .flex_1()
            .min_w_0()
            .ml(rems(1.333333))
            .px(px(6.))
            .flex()
            .items_center()
            .truncate()
            .child(format::line(label, NAME_CHARS))
            .child(
                div()
                    .font_family(mono)
                    .text_size(rems(0.766667))
                    .text_color(muted)
                    .child(format!("({})", format::line(arguments, NAME_CHARS))),
            )
            .into_any_element(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lunport_service::desktop_core::sql::{ColumnNode, RelationNode, SchemaNode};

    #[test]
    fn the_public_schema_and_its_tables_show_open_at_first() {
        let schema = |name: &str| SchemaNode {
            name: name.into(),
            relations: vec![RelationNode {
                name: "orders".into(),
                kind: RelationKind::Table,
                columns: vec![ColumnNode {
                    name: "id".into(),
                    type_name: "int8".into(),
                    primary_key: true,
                }],
            }],
            functions: Vec::new(),
        };
        let tree = SchemaTree {
            truncated: false,
            schemas: vec![schema("sales"), schema("public")],
        };
        let open = first_open(&tree);
        assert!(open.contains(&schema_key("public")));
        assert!(open.contains(&group_key("public", Group::Tables)));
        assert!(!open.contains(&schema_key("sales")));
        assert_eq!(Group::of(RelationKind::MaterializedView).name(), "Views");
    }
}
