//! The explorer beside the console, as the web workspace's database explorer: its heading and filter, the database's branch with
//! its SQL Console and schema refresh, then the schema, its Tables, Views and Functions, and a relation's columns. Only open branches
//! are listed, one fixed-height row each, so a schema of thousands of tables stays quick to draw and to filter.
use super::{format, *};
use crate::ui;
use gpui::{App, Div, ElementId, FontWeight, SharedString, Stateful, px};
use gpui_component::{
    Disableable,
    button::{Button, ButtonVariants},
    input::Input,
};
use lunport_service::desktop_core::{database_editor::DatabaseKind, sql::RelationKind};
use std::rc::Rc;

/// What the explorer says when the schema was cut short.
const TRUNCATED: &str = "Lunport shows the first 5,000 tables and views.";
const ROW_HEIGHT: f32 = 1.65;
const NAME_CHARS: usize = 200;

#[derive(Clone, Copy, PartialEq)]
enum Group {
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
enum Row {
    Schema { key: String, name: String, open: bool },
    Group { key: String, group: Group, count: usize, open: bool },
    Relation { key: String, schema: String, name: String, open: bool },
    Column { name: String, type_name: String, primary_key: bool },
    Function { name: String, arguments: String },
}

impl SqlConsole {
    fn filter_terms(&self, cx: &App) -> Vec<String> {
        self.filter
            .read(cx)
            .value()
            .to_lowercase()
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    }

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
    fn tree_rows(&self, terms: &[String]) -> Vec<Row> {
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
    fn toggle_branch(&mut self, key: &str, filtering: bool, cx: &mut Context<Self>) {
        if filtering {
            if !self.filter_folded.remove(key) {
                self.filter_folded.insert(key.to_owned());
            }
        } else {
            self.toggle_open(key);
        }
        cx.notify();
    }

    fn toggle_open(&mut self, key: &str) {
        let Some(tree) = &self.schema else { return };
        let open = self.tree_open.get_or_insert_with(|| first_open(tree));
        if !open.remove(key) {
            open.insert(key.to_owned());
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
            .px(rems(0.4))
            .flex()
            .items_center()
            .gap(rems(0.333333))
            .rounded(rems(0.333333))
            .cursor_pointer()
            .hover(move |row| row.bg(hover))
            .when(open, |row| row.font_weight(FontWeight::MEDIUM))
            .child(ui::icon(if open { "chevron-down" } else { "chevron-right" }).size(rems(0.75)).flex_none())
    }

    fn tree_row(&self, index: usize, row: &Row, filtering: bool, cx: &mut Context<Self>) -> gpui::AnyElement {
        let theme = cx.theme();
        let (muted, hover, mono) = (theme.muted_foreground, theme.sidebar_accent, ui::mono(cx));
        let name = |text: &str| div().flex_1().min_w_0().truncate().child(format::line(text, NAME_CHARS));
        let id = |kind: &'static str| ElementId::NamedInteger(kind.into(), index as u64);
        match row {
            Row::Schema { key, name: label, open } => {
                let key = key.clone();
                Self::toggle_row(id("schema-branch"), 0., *open, cx)
                    .child(ui::icon("folder").size(rems(0.875)).flex_none())
                    .child(name(label))
                    .on_click(cx.listener(move |this, _, _, cx| this.toggle_branch(&key, filtering, cx)))
                    .into_any_element()
            }
            Row::Group { key, group, count, open } => {
                let key = key.clone();
                Self::toggle_row(id("schema-group"), 0.666667, *open, cx)
                    .child(div().flex_1().min_w_0().truncate().child(group.name()))
                    .child(
                        div()
                            .flex_none()
                            .text_size(rems(0.766667))
                            .text_color(muted)
                            .font_weight(FontWeight::NORMAL)
                            .child(format::count(*count as u64)),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| this.toggle_branch(&key, filtering, cx)))
                    .into_any_element()
            }
            Row::Relation { key, schema, name: label, open } => {
                let key = key.clone();
                let (schema, relation) = (schema.clone(), label.clone());
                let browse = self.phase == Phase::Ready;
                div()
                    .h(rems(ROW_HEIGHT))
                    .flex_1()
                    .min_w_0()
                    .ml(rems(1.333333))
                    .flex()
                    .items_center()
                    .gap(px(2.))
                    .rounded(rems(0.333333))
                    .hover(move |row| row.bg(hover))
                    .child(
                        Button::new(id("relation-columns"))
                            .ghost()
                            .size(rems(1.6))
                            .icon(
                                ui::icon(if *open { "chevron-down" } else { "chevron-right" })
                                    .size(rems(0.75)),
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.toggle_open(&key);
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .id(id("browse-relation"))
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .pr(rems(0.266667))
                            .flex()
                            .items_center()
                            .gap(rems(0.333333))
                            .when(browse, |row| row.cursor_pointer())
                            .child(ui::icon("table-2").size(rems(0.875)).flex_none())
                            .child(name(label))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if this.phase == Phase::Ready {
                                    this.browse(&schema, &relation, window, cx);
                                }
                            })),
                    )
                    .into_any_element()
            }
            Row::Column { name: label, type_name, primary_key } => div()
                .h(rems(ROW_HEIGHT))
                .flex_1()
                .min_w_0()
                .ml(rems(2.266667))
                .px(rems(0.4))
                .flex()
                .items_center()
                .justify_between()
                .gap(rems(0.533333))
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
                .px(rems(0.4))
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

    /// A note of the database's branch: what it waits for, or what went wrong in the danger colour.
    fn note(text: impl Into<SharedString>, alert: bool, cx: &App) -> Div {
        let theme = cx.theme();
        div()
            .flex_none()
            .px(rems(0.266667))
            .py(rems(0.266667))
            .text_size(rems(0.8))
            .text_color(if alert { theme.danger } else { theme.muted_foreground })
            .child(text.into())
    }

    pub(super) fn explorer(&self, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (muted, border, sidebar, card, input) =
            (theme.muted_foreground, theme.border, theme.sidebar, theme.group_box, theme.input);
        let (hover, active) = (theme.sidebar_accent, theme.sidebar_primary);
        let terms = self.filter_terms(cx);
        let filtering = !terms.is_empty();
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
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(muted)
                            .child("Databases"),
                    )
                    .child(
                        ui::icon_button("collapse-databases", "list-collapse", "Collapse all")
                            .size(rems(1.866667))
                            .text_color(muted)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.source_open = false;
                                this.filter
                                    .update(cx, |filter, cx| filter.set_value("", window, cx));
                                cx.notify();
                            })),
                    ),
            )
            .child(
                Input::new(&self.filter)
                    .h(rems(1.866667))
                    .text_size(rems(0.8))
                    .bg(card)
                    .border_color(input)
                    .prefix(ui::icon("search").size(rems(0.875)).text_color(muted)),
            );

        let record = self.record.as_ref();
        let name = record.map_or_else(|| "Database".to_owned(), |r| format::line(&r.database.name, NAME_CHARS));
        let cloud = record.is_none_or(|r| r.database.kind() == DatabaseKind::CloudSql);
        let connecting = self.phase == Phase::Connecting;
        let source = div()
            .id("console-source")
            .flex_none()
            .min_h(rems(1.933333))
            .px(rems(0.4))
            .flex()
            .items_center()
            .gap(rems(0.333333))
            .rounded(rems(0.333333))
            .cursor_pointer()
            .text_color(active)
            .hover(move |row| row.bg(hover))
            .when(self.source_open, |row| row.font_weight(FontWeight::MEDIUM))
            .child(
                ui::icon(if self.source_open { "chevron-down" } else { "chevron-right" })
                    .size(rems(0.75))
                    .flex_none(),
            )
            .child(
                ui::icon(match (connecting, cloud) {
                    (true, _) => "loader-circle",
                    (false, true) => "cloud",
                    (false, false) => "database",
                })
                .size(rems(0.875))
                .flex_none(),
            )
            .child(div().flex_1().min_w_0().truncate().child(name))
            .children(record.map(|r| super::toolbar::environment_label(r.environment, cx)))
            .on_click(cx.listener(|this, _, _, cx| {
                this.source_open = !this.source_open;
                cx.notify();
            }));

        let mut branch = div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .pt(px(5.))
            .px(rems(0.533333))
            .pb(rems(0.533333))
            .child(source);
        if self.source_open {
            let open = matches!(self.phase, Phase::Ready | Phase::Running | Phase::Schema);
            let mut notes = Vec::new();
            match self.phase {
                Phase::Connecting => notes.push(Self::note("Connecting…", false, cx)),
                Phase::Closed | Phase::Password | Phase::LockConfirmation if !self.status.is_empty() => {
                    notes.push(Self::note(format::block(&self.status, None), true, cx))
                }
                _ => {}
            }
            if let Some(error) = &self.schema_error {
                notes.push(Self::note(format::block(error, None), true, cx));
            }
            if self.schema.as_ref().is_some_and(|tree| tree.truncated) {
                notes.push(Self::note(TRUNCATED, false, cx));
            }
            if open && self.schema_error.is_none() {
                match &self.schema {
                    None => notes.push(Self::note("Loading schema…", false, cx)),
                    Some(tree) if tree.schemas.is_empty() => {
                        notes.push(Self::note("No schemas found.", false, cx))
                    }
                    _ => {}
                }
            }
            let rows = Rc::new(self.tree_rows(&terms));
            if filtering && rows.is_empty() && self.schema.is_some() {
                notes.push(Self::note("No matching objects.", false, cx));
            }
            let actions = div()
                .flex_none()
                .flex()
                .items_center()
                .gap(px(4.))
                .child(
                    div()
                        .id("open-sql-editor")
                        .flex_1()
                        .min_w_0()
                        .h(rems(ROW_HEIGHT))
                        .px(rems(0.4))
                        .flex()
                        .items_center()
                        .gap(rems(0.333333))
                        .rounded(rems(0.333333))
                        .cursor_pointer()
                        .hover(move |row| row.bg(hover))
                        .child(ui::icon("square-terminal").size(rems(0.875)).flex_none())
                        .child("SQL Console")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.editor.update(cx, |editor, cx| editor.focus(window, cx));
                        })),
                )
                .child(
                    ui::icon_button("refresh-schema", "rotate-cw", "Refresh schema")
                        .size(rems(1.866667))
                        .text_color(muted)
                        .disabled(self.phase != Phase::Ready)
                        .on_click(cx.listener(|this, _, _, cx| this.read_schema(cx))),
                );
            let count = rows.len();
            branch = branch.child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .pl(rems(0.8))
                    .child(actions)
                    .children(notes)
                    .child(
                        gpui::uniform_list(
                            "sql-schema-tree",
                            count,
                            cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                                range
                                    .filter_map(|index| {
                                        // A list item is sized to the list, so the row sits in a
                                        // full-width line that keeps its indent and right edge.
                                        let row = this.tree_row(index, rows.get(index)?, filtering, cx);
                                        Some(div().w_full().h(rems(ROW_HEIGHT)).flex().child(row))
                                    })
                                    .collect::<Vec<_>>()
                            }),
                        )
                        .flex_1()
                        .min_h_0(),
                    ),
            );
        }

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
            .child(tools)
            .child(branch)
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
