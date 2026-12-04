//! The results of the last run, as the web console shows them: a tab for each statement and Messages, a page of a result's rows
//! under its column names with each row's number, the pager with Details and Export, and the details of the selected row beside
//! the grid.
use super::{execution::Outcome, format, *};
use crate::ui;
use gpui::{
    AnyElement, App, ClickEvent, ClipboardItem, Corner, Div, ElementId, FontWeight,
    Stateful, px,
};
use gpui_component::{
    Disableable, Selectable, Sizable,
    button::{Button, ButtonVariants},
    menu::{DropdownMenu, PopupMenu, PopupMenuItem},
};
use lunport_service::desktop_core::sql::Truncation;

/// The columns the grid shows at once; the pager moves between groups of them.
const COLUMNS: usize = 32;
/// The characters of a value a grid cell holds, past what its widest column shows.
const GRID_CHARS: usize = 512;
/// The rows a table's preview reads, as `table_preview_sql` limits them.
const TABLE_ROWS: u32 = 200;

/// A button of the web console's smallest size, as the pager holds; `after` puts the icon after the label.
fn pager_button(id: &'static str, icon_name: &str, label: &'static str, after: bool) -> Button {
    let symbol = || ui::icon(icon_name).size(rems(0.75));
    Button::new(id).ghost().xsmall().h(rems(1.5)).px(rems(0.5)).child(
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(rems(0.25))
            .text_size(rems(0.75))
            .line_height(relative(1.))
            .font_weight(FontWeight::MEDIUM)
            .when(!after, |content| content.child(symbol()))
            .child(label)
            .when(after, |content| content.child(symbol())),
    )
}

/// What a result tab says beside its title.
fn summary(tab: &ResultTab) -> String {
    match &tab.outcome {
        None => "not run".into(),
        Some(Outcome::Rows { elapsed_ms, .. }) => format!(
            "{} rows · {} ms",
            format::count(tab.grid.as_ref().map_or(0, |grid| grid.count)),
            format::count(*elapsed_ms)
        ),
        Some(Outcome::Done {
            command_tag,
            elapsed_ms,
        }) => format!("{command_tag} · {} ms", format::count(*elapsed_ms)),
        Some(Outcome::Failed(_)) => "failed".into(),
        Some(Outcome::Canceled) => "canceled".into(),
    }
}

/// What a result cut short adds to its pager.
fn truncation(truncated: Option<Truncation>, rows: u32) -> Option<String> {
    let kept = |rows: u32| {
        if rows == 0 {
            "Lunport kept no rows: this result does not fit in its memory limit.".to_owned()
        } else {
            format!(
                "Lunport kept the first {} rows, as many as fit in its memory limit.",
                format::count(rows)
            )
        }
    };
    match truncated? {
        Truncation::Rows => Some(format!("Lunport kept the first {} rows.", format::count(rows))),
        Truncation::Bytes => Some(kept(rows)),
        Truncation::Kept => Some(kept(rows) + " Results in this console's other tabs count toward the limit; closing them frees room."),
    }
}

/// How wide a column of the grid is drawn, in rems: as its name or its longest value on this page, within the web console's limit.
fn column_width(name: &str, values: impl Iterator<Item = usize>) -> f32 {
    let heading = name.chars().count() as f32 * 0.47;
    let widest = values.max().unwrap_or(0).min(60) as f32 * 0.482;
    (heading.max(widest) + 1.6).clamp(2.4, 25.6)
}

impl SqlConsole {
    /// What a result is called in its tab and its messages: a table's one result is its preview.
    fn result_title(&self, index: usize) -> String {
        if self.table_id.is_some() { "Preview".into() } else { format!("Result {}", index + 1) }
    }

    /// The lines a run said along the way: each command's tag, and why a statement failed or was canceled.
    fn messages(&self) -> Vec<String> {
        self.results
            .iter()
            .enumerate()
            .filter_map(|(index, tab)| match tab.outcome.as_ref()? {
                Outcome::Rows { .. } => None,
                Outcome::Done {
                    command_tag,
                    elapsed_ms,
                } => Some(format!("{command_tag} · {elapsed_ms} ms")),
                Outcome::Failed(message) => Some(format!("{} · {message}", self.result_title(index))),
                Outcome::Canceled => Some(format!("{} · Canceled", self.result_title(index))),
            })
            .collect()
    }

    fn result_tab(&self, index: usize, title: String, said: Option<String>, cx: &mut Context<Self>) -> Stateful<Div> {
        let theme = cx.theme();
        let chosen = index == self.selected;
        div()
            .id(ElementId::NamedInteger("sql-result".into(), index as u64))
            .h(rems(1.866667))
            .px(rems(0.666667))
            .mb(px(-1.))
            .flex()
            .items_center()
            .gap(rems(0.4))
            .rounded_t(px(6.))
            .border_t_1()
            .border_l_1()
            .border_r_1()
            .text_size(rems(0.8))
            .cursor_pointer()
            .when(chosen, |tab| {
                tab.border_color(theme.border)
                    .bg(theme.background)
                    .text_color(theme.foreground)
                    .font_weight(FontWeight::SEMIBOLD)
            })
            .when(!chosen, |tab| {
                tab.border_color(gpui::transparent_black())
                    .text_color(theme.muted_foreground)
            })
            .child(title)
            .children(said.map(|said| {
                div()
                    .font_weight(FontWeight::NORMAL)
                    .text_color(theme.muted_foreground)
                    .child(said)
            }))
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.selected != index {
                    this.reset_grid_scroll();
                }
                this.selected = index;
                cx.notify();
            }))
    }

    pub(super) fn results(&self, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (border, muted, danger, foreground) = (theme.border, theme.muted_foreground, theme.danger, theme.foreground);
        let mono = ui::mono(cx);
        let section = div().flex_1().min_h_0().min_w_0().flex().flex_col();
        if self.results.is_empty() {
            return section;
        }
        let messages_tab = self.results.len();
        let mut tabs = div()
            .id("sql-result-tabs")
            .flex_none()
            .max_h(rems(6.))
            .overflow_y_scroll()
            .flex()
            .flex_wrap()
            .items_end()
            .gap(px(2.))
            .pt(rems(0.4))
            .px(rems(0.8))
            .border_b_1()
            .border_color(border);
        for (index, tab) in self.results.iter().enumerate() {
            tabs = tabs.child(self.result_tab(index, self.result_title(index), Some(summary(tab)), cx));
        }
        tabs = tabs.child(self.result_tab(messages_tab, "Messages".into(), None, cx));
        let outcome = |text: String, color| {
            div()
                .flex_none()
                .px(rems(0.8))
                .py(rems(0.533333))
                .font_family(mono.clone())
                .text_size(rems(0.8))
                .text_color(color)
                .child(text)
        };
        // A table's preview shows its rows without the tabs, unless the run said something.
        let previewing = self.table_id.is_some();
        let section = section.when(!previewing || !self.messages().is_empty(), |section| section.child(tabs));
        if self.selected == messages_tab {
            return section.child(
                div()
                    .id("sql-messages")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .px(rems(0.8))
                    .py(rems(0.533333))
                    .font_family(mono.clone())
                    .text_size(rems(0.8))
                    .children(
                        self.messages()
                            .into_iter()
                            .map(|line| div().py(px(2.)).child(format::block(&line, None))),
                    ),
            );
        }
        let Some(tab) = self.results.get(self.selected) else {
            return section;
        };
        match (&tab.outcome, &tab.grid) {
            (Some(Outcome::Rows { truncated, .. }), Some(grid)) => section
                .when(grid.count == 0 && truncated.is_none(), |section| {
                    section.child(outcome("No rows.".into(), foreground))
                })
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .min_w_0()
                        .flex()
                        .child(self.grid_view(grid, cx))
                        .children(self.details(grid, cx)),
                )
                .child(self.pager(grid, *truncated, cx)),
            (
                Some(Outcome::Done {
                    command_tag,
                    elapsed_ms,
                }),
                _,
            ) => section.child(outcome(
                format!("{command_tag} · {} ms", format::count(*elapsed_ms)),
                foreground,
            )),
            (Some(Outcome::Failed(message)), _) => section.child(outcome(format::block(message, None), danger)),
            (Some(Outcome::Canceled), _) => section.child(outcome("Canceled".into(), foreground)),
            (None, _) if previewing && self.phase == Phase::Running => {
                section.child(outcome("Loading rows…".into(), foreground))
            }
            _ => section.child(div().text_color(muted)),
        }
    }

    fn grid_view(&self, grid: &Grid, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let (muted, border, mono, ground) = (theme.muted_foreground, theme.border, ui::mono(cx), theme.background);
        let (head, hover, chosen) = (theme.muted, theme.muted, theme.accent);
        let line = border.opacity(0.6);
        let shown: Vec<usize> = (grid.first_column..(grid.first_column + COLUMNS).min(grid.columns.len())).collect();
        let widths: Vec<f32> = shown
            .iter()
            .map(|&column| {
                column_width(
                    &grid.columns[column].name,
                    grid.rows.iter().map(|row| {
                        row.get(column)
                            .map_or(4, |value| value.as_ref().map_or(4, |text| text.chars().count()))
                    }),
                )
            })
            .collect();
        let last = grid.offset as usize + grid.rows.len();
        let number = (last.max(1).to_string().len() as f32 * 0.48 + 1.333333).max(2.533333);
        let total = number + widths.iter().sum::<f32>();
        // The row numbers stay at the grid's left edge while its columns scroll sideways, as the web grid's sticky column does: each
        // is drawn last in its row, over the cells, moved right by as much as the grid has scrolled.
        // The offset is clamped to the grid's width once it has been laid out.
        let (offset, most) = (self.grid_scroll.offset().x, self.grid_scroll.max_offset().width);
        let scrolled = if most > px(0.) { (-offset).clamp(px(0.), most) } else { (-offset).max(px(0.)) };
        let number_cell = |cell: Div| {
            cell.absolute()
                .top_0()
                .bottom_0()
                .left(scrolled)
                .w(rems(number))
                .px(rems(0.666667))
                .flex()
                .items_center()
                .justify_end()
                .text_color(muted)
                .font_weight(FontWeight::MEDIUM)
        };
        let heading = div()
            .flex_none()
            .relative()
            .flex()
            .bg(head)
            .border_b_1()
            .border_color(border)
            .text_size(rems(0.833333))
            .line_height(rems(1.25))
            .font_weight(FontWeight::SEMIBOLD)
            .child(div().w(rems(number)).flex_none())
            .children(shown.iter().zip(&widths).map(|(&column, &width)| {
                div()
                    .w(rems(width))
                    .flex_none()
                    .px(rems(0.8))
                    .py(rems(0.4))
                    .truncate()
                    .child(format::line(&grid.columns[column].name, GRID_CHARS))
            }))
            .child(number_cell(div()).bg(head).child("#"));
        let displayed = (grid.result_id, grid.offset);
        let rows = grid.rows.iter().enumerate().map(|(index, row)| {
            let selected = grid.selected_row == Some(index);
            div()
                .id(ElementId::NamedInteger("sql-row".into(), index as u64))
                .group("sql-row")
                .flex_none()
                .relative()
                .flex()
                .border_b_1()
                .border_color(line)
                .line_height(rems(1.2))
                .when(selected, |row| row.bg(chosen))
                .when(!selected, |row| row.hover(move |row| row.bg(hover)))
                .on_click(cx.listener(move |this, event: &ClickEvent, _, cx| {
                    if let Some(grid) = this
                        .grid_mut()
                        .filter(|grid| (grid.result_id, grid.offset) == displayed)
                    {
                        if grid.selected_row != Some(index) {
                            grid.expanded = None;
                        }
                        grid.selected_row = Some(index);
                        if event.modifiers().shift {
                            grid.details = true;
                        }
                    }
                    cx.notify();
                }))
                .child(div().w(rems(number)).flex_none())
                .children(shown.iter().zip(&widths).map(|(&column, &width)| {
                    let cell = div()
                        .w(rems(width))
                        .flex_none()
                        .px(rems(0.8))
                        .py(rems(0.266667))
                        .truncate()
                        .font_family(mono.clone())
                        .text_size(rems(0.8));
                    match row.get(column).and_then(Option::as_deref) {
                        None => cell.italic().text_color(muted).child("NULL"),
                        Some(text) => cell.child(format::line(text, GRID_CHARS)),
                    }
                }))
                .child(
                    number_cell(div())
                        .text_size(rems(0.8))
                        .when(selected, |cell| cell.bg(chosen))
                        .when(!selected, |cell| cell.bg(ground).group_hover("sql-row", move |cell| cell.bg(hover)))
                        .child(format::count(grid.offset as u64 + index as u64 + 1)),
                )
        });
        let mut grid_area = div()
            .id("sql-grid")
            .flex_1()
            .min_w_0()
            .min_h_0()
            .overflow_x_scroll()
            .track_scroll(&self.grid_scroll);
        // A vertical wheel turn scrolls the rows only, and a sideways one the columns only.
        grid_area.style().restrict_scroll_to_axis = Some(true);
        let mut row_area = div()
            .id("sql-grid-rows")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.grid_rows_scroll)
            .flex()
            .flex_col()
            .children(rows);
        row_area.style().restrict_scroll_to_axis = Some(true);
        grid_area
            .child(
                div()
                    .w(rems(total))
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(heading)
                    .child(row_area),
            )
            .into_any_element()
    }

    /// Brings a new result's grid back to its first row and column.
    pub(super) fn reset_grid_scroll(&self) {
        self.grid_scroll.set_offset(gpui::Point::default());
        self.grid_rows_scroll.set_offset(gpui::Point::default());
    }

    fn pager(&self, grid: &Grid, truncated: Option<Truncation>, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let live = matches!(self.phase, Phase::Ready | Phase::Running | Phase::Schema);
        let shown = grid.offset + grid.rows.len() as u32;
        let first = if grid.count == 0 { 0 } else { grid.offset + 1 };
        let mut pager = div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(rems(0.666667))
            .px(rems(0.8))
            .py(rems(0.266667))
            .border_t_1()
            .border_color(theme.border)
            .text_size(rems(0.8))
            .text_color(theme.muted_foreground);
        let previewing = self.table_id.is_some();
        pager = if previewing {
            let rows = if grid.count == 1 { "row" } else { "rows" };
            pager
                .child(format!("{} {rows} in preview", format::count(grid.count)))
                .child(format!("Limit {TABLE_ROWS}"))
        } else {
            pager.child(format!(
                "Rows {}–{} of {}",
                format::count(first),
                format::count(shown),
                format::count(grid.count)
            ))
        };
        pager = pager.children(truncation(truncated, grid.count));
        let wide = grid.columns.len() > COLUMNS;
        if wide {
            pager = pager.child(format!(
                "Columns {}–{} of {}",
                grid.first_column + 1,
                (grid.first_column + COLUMNS).min(grid.columns.len()),
                grid.columns.len()
            ));
        }
        pager = pager.child(div().flex_1());
        if wide {
            pager = pager
                .child(
                    pager_button("earlier-columns", "chevron-left", "Earlier columns", false)
                        .disabled(grid.first_column == 0)
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(grid) = this.grid_mut() {
                                grid.first_column = grid.first_column.saturating_sub(COLUMNS);
                            }
                            cx.notify();
                        })),
                )
                .child(
                    pager_button("later-columns", "chevron-right", "Later columns", true)
                        .disabled(grid.first_column + COLUMNS >= grid.columns.len())
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(grid) = this.grid_mut() {
                                if grid.first_column + COLUMNS < grid.columns.len() {
                                    grid.first_column += COLUMNS;
                                }
                            }
                            cx.notify();
                        })),
                );
        }
        let view = cx.entity().downgrade();
        let kept = truncated.map(|_| format!("Exports the {} rows Lunport kept.", format::count(grid.count)));
        if !previewing {
            pager = pager
                .child(
                    pager_button("prev-rows", "chevron-left", "Previous", false)
                        .disabled(!live || grid.offset == 0)
                        .on_click(cx.listener(|this, _, _, cx| this.page(false, cx))),
                )
                .child(
                    pager_button("next-rows", "chevron-right", "Next", true)
                        .disabled(!live || shown >= grid.count)
                        .on_click(cx.listener(|this, _, _, cx| this.page(true, cx))),
                );
        }
        pager
            .child(
                pager_button("row-details", "panel-right", "Details", false)
                    .selected(grid.details && grid.selected_row.is_some())
                    .disabled(grid.selected_row.is_none())
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(grid) = this.grid_mut() {
                            grid.details = !grid.details;
                        }
                        cx.notify();
                    })),
            )
            .child(
                pager_button("export-result", "download", "Export", false)
                    .disabled(self.phase != Phase::Ready)
                    .dropdown_menu_with_anchor(Corner::BottomRight, move |menu: PopupMenu, _, _| {
                        let menu = match &kept {
                            Some(kept) => menu.label(kept.clone()),
                            None => menu,
                        };
                        let (csv, json) = (view.clone(), view.clone());
                        menu.item(PopupMenuItem::new("CSV").on_click(move |_, _, cx| {
                            let _ = csv.update(cx, |this, cx| this.export(ExportFormat::Csv, cx));
                        }))
                        .item(PopupMenuItem::new("JSON").on_click(move |_, _, cx| {
                            let _ = json.update(cx, |this, cx| this.export(ExportFormat::Json, cx));
                        }))
                    }),
            )
    }

    /// A table's columns in place of its rows: each column's name, its type and whether it is part of the primary key, from the
    /// schema the console read.
    pub(super) fn table_columns(&self, table: &TablePreview, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (border, head, foreground) = (theme.border, theme.muted, theme.foreground);
        let mono = ui::mono(cx);
        let section = div().flex_1().min_h_0().min_w_0().flex().flex_col();
        let say = |text: &'static str| {
            div()
                .px(rems(0.8))
                .py(rems(0.533333))
                .font_family(mono.clone())
                .text_size(rems(0.8))
                .text_color(foreground)
                .child(text)
        };
        let relation = self
            .schema
            .as_ref()
            .and_then(|tree| tree.schemas.iter().find(|schema| schema.name == table.schema))
            .and_then(|schema| schema.relations.iter().find(|relation| relation.name == table.relation));
        let Some(relation) = relation else {
            return section.child(say("Column metadata is unavailable."));
        };
        if relation.columns.is_empty() {
            return section.child(say("No columns."));
        }
        let rows: Vec<[String; 3]> = relation
            .columns
            .iter()
            .map(|column| {
                let key = if column.primary_key { "Primary key" } else { "" };
                [format::block(&column.name, None), format::block(&column.type_name, None), key.to_owned()]
            })
            .collect();
        let headings = ["Column", "Type", "Key"];
        // The table spans the pane and shares the room out by each column's widest text, as a browser lays out a full-width table.
        let shares: Vec<f32> = (0..3)
            .map(|index| {
                let widest = rows.iter().map(|row| row[index].chars().count()).max().unwrap_or(0);
                (widest as f32 * 7.2).max(headings[index].len() as f32 * 7.) + 24.
            })
            .collect();
        let cell = |share: f32| {
            let mut cell = div().flex_basis(px(0.)).min_w_0().px(rems(0.8)).truncate();
            cell.style().flex_grow = Some(share);
            cell
        };
        let heading = div()
            .flex_none()
            .flex()
            .bg(head)
            .border_b_1()
            .border_color(border)
            .text_size(rems(0.833333))
            .line_height(rems(1.25))
            .font_weight(FontWeight::SEMIBOLD)
            .children(headings.iter().zip(&shares).map(|(text, share)| cell(*share).py(px(6.)).child(*text)));
        let body = div()
            .id("sql-table-columns")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .font_family(mono.clone())
            .text_size(rems(0.8))
            .line_height(rems(1.2))
            .children(rows.into_iter().map(|row| {
                div()
                    .flex()
                    .border_b_1()
                    .border_color(border.opacity(0.6))
                    .children(row.into_iter().zip(&shares).map(|(text, share)| cell(*share).py(px(4.)).child(text)))
            }));
        section.child(heading).child(body)
    }

    /// The selected row's fields beside the grid: each column's name and type, its value, and a button that copies it.
    fn details(&self, grid: &Grid, cx: &mut Context<Self>) -> Option<Div> {
        let index = grid.selected_row.filter(|_| grid.details)?;
        let row = grid.rows.get(index)?;
        let theme = cx.theme();
        let (border, muted, card, mono) = (theme.border, theme.muted_foreground, theme.group_box, ui::mono(cx));
        let displayed = (grid.result_id, grid.offset);
        let fields = grid.columns.iter().zip(row).enumerate().map(|(column, (heading, value))| {
            let full = grid.expanded == Some(column);
            let json = matches!(heading.type_name.as_str(), "json" | "jsonb");
            let shown = value
                .as_deref()
                .map(|text| if json { format::json(text).unwrap_or_else(|| text.to_owned()) } else { text.to_owned() });
            let long = shown.as_ref().is_some_and(|text| text.chars().count() > format::CELL_CHARS);
            let quiet = |text: &'static str| div().italic().text_color(muted).child(text);
            let body: AnyElement = match shown.as_deref() {
                None => quiet("NULL").into_any_element(),
                Some("") => quiet("Empty string").into_any_element(),
                Some(text) => div()
                    .id(ElementId::NamedInteger("record-value".into(), column as u64))
                    .max_h(rems(16.))
                    .overflow_y_scroll()
                    .font_family(mono.clone())
                    .child(format::block(text, (!full).then_some(format::CELL_CHARS)))
                    .into_any_element(),
            };
            div()
                .flex_none()
                .flex()
                .flex_col()
                .gap(rems(0.266667))
                .px(rems(0.8))
                .py(rems(0.533333))
                .border_b_1()
                .border_color(border)
                .child(
                    div()
                        .min_h(rems(1.6))
                        .flex()
                        .items_center()
                        .gap(rems(0.4))
                        .child(
                            div()
                                .flex_none()
                                .max_w(relative(0.7))
                                .truncate()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(format::line(&heading.name, GRID_CHARS)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(rems(0.733333))
                                .text_color(muted)
                                .child(format::line(&heading.type_name, GRID_CHARS)),
                        )
                        .when(value.is_some(), |line| {
                            line.child(
                                div().ml_auto().child(
                                    ui::icon_button(
                                        ElementId::NamedInteger("copy-field".into(), column as u64),
                                        "copy",
                                        "Copy value",
                                    )
                                    .size(rems(1.6))
                                    .text_color(muted)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(Some(value)) = this
                                            .grid()
                                            .filter(|g| (g.result_id, g.offset) == displayed)
                                            .and_then(|g| g.rows.get(index))
                                            .and_then(|r| r.get(column))
                                        {
                                            cx.write_to_clipboard(ClipboardItem::new_string(value.clone()));
                                        }
                                    })),
                                ),
                            )
                        }),
                )
                .child(
                    div()
                        .text_size(rems(0.8))
                        .child(body)
                        .when(long, |value| {
                            value.child(
                                div().mt(rems(0.4)).child(
                                    pager_button_outline(
                                        ElementId::NamedInteger("full-value".into(), column as u64),
                                        if full { "Show less" } else { "Show full value" },
                                        cx,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(grid) = this
                                            .grid_mut()
                                            .filter(|g| (g.result_id, g.offset) == displayed)
                                        {
                                            grid.expanded = if grid.expanded == Some(column) { None } else { Some(column) };
                                        }
                                        cx.notify();
                                    })),
                                ),
                            )
                        }),
                )
        });
        Some(
            div()
                .w(relative(0.34))
                .min_w(rems(16.))
                .max_w(rems(24.))
                .flex_none()
                .h_full()
                .flex()
                .flex_col()
                .border_l_1()
                .border_color(border)
                .bg(card)
                .child(
                    div()
                        .flex_none()
                        .flex()
                        .items_center()
                        .justify_between()
                        .pl(rems(0.8))
                        .pr(rems(0.533333))
                        .py(rems(0.266667))
                        .border_b_1()
                        .border_color(border)
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(format!("Row {}", format::count(grid.offset as u64 + index as u64 + 1))),
                        )
                        .child(
                            ui::icon_button("close-row-details", "close", "Close row details")
                                .size(rems(1.866667))
                                .text_color(muted)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let Some(grid) = this.grid_mut() {
                                        grid.details = false;
                                    }
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    div()
                        .id("record-fields")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .children(fields),
                ),
        )
    }
}

/// An outlined button of the smallest size with a label alone.
fn pager_button_outline(id: impl Into<ElementId>, label: &'static str, cx: &App) -> Button {
    Button::new(id).custom(super::toolbar::outlined(cx)).xsmall().h(rems(1.5)).px(rems(0.5)).child(
        div()
            .text_size(rems(0.75))
            .line_height(relative(1.))
            .font_weight(FontWeight::MEDIUM)
            .child(label),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_preview_reads_as_many_rows_as_its_pager_says() {
        let sql = lunport_service::desktop_core::sql::table_preview_sql("public", "orders");
        assert!(sql.ends_with(&format!("LIMIT {TABLE_ROWS};")), "{sql}");
    }

    #[test]
    fn a_column_is_as_wide_as_its_name_or_value_within_the_limit() {
        assert!(column_width("id", [1].into_iter()) >= 2.4);
        assert!(column_width("customer", [11].into_iter()) > column_width("id", [1].into_iter()));
        assert_eq!(column_width("note", [2_000].into_iter()), 25.6);
        assert_eq!(column_width(&"x".repeat(200), std::iter::empty()), 25.6);
        assert_eq!(
            truncation(Some(Truncation::Rows), 10_000).as_deref(),
            Some("Lunport kept the first 10,000 rows.")
        );
        assert!(truncation(None, 3).is_none());
    }
}
