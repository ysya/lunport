//! The results of the last run, as the web console shows them: a tab for each statement and Messages, a page of a result's rows
//! under its column names with each row's number, the pager with Details and Export, and the details of the selected row beside
//! the grid.
use crate::i18n::{message, tr};
use super::{execution::Outcome, format, *};
use crate::ui;
use gpui::{
    AnyElement, App, ClickEvent, ClipboardItem, Corner, Div, ElementId, FontWeight,
    SharedString, Stateful, px,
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
fn pager_button(id: &'static str, icon_name: &str, label: impl Into<SharedString>, after: bool) -> Button {
    let label = label.into();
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
        None => tr("not run").into(),
        Some(Outcome::Rows { elapsed_ms, .. }) => message("{0} rows · {1} ms", &[&format::count(tab.grid.as_ref().map_or(0, |grid| grid.count)), &format::count(*elapsed_ms)]),
        Some(Outcome::Done {
            command_tag,
            elapsed_ms,
        }) => format!("{command_tag} · {} ms", format::count(*elapsed_ms)),
        Some(Outcome::Failed(_)) => tr("failed").into(),
        Some(Outcome::Canceled) => tr("canceled").into(),
    }
}

/// What a result cut short adds to its pager.
fn truncation(truncated: Option<Truncation>, rows: u32) -> Option<String> {
    let kept = |rows: u32| {
        if rows == 0 {
            tr("Lunport kept no rows: this result does not fit in its memory limit.").to_owned()
        } else {
            message("Lunport kept the first {0} rows, as many as fit in its memory limit.", &[&format::count(rows)])
        }
    };
    match truncated? {
        Truncation::Rows => Some(message("Lunport kept the first {0} rows.", &[&format::count(rows)])),
        Truncation::Bytes => Some(kept(rows)),
        Truncation::Kept => Some(kept(rows) + tr(" Results in this console's other tabs count toward the limit; closing them frees room.")),
    }
}

/// How wide a column of the grid is drawn, in rems: as its name or its longest value on this page, within the web console's limit.
fn column_width(name: &str, values: impl Iterator<Item = usize>) -> f32 {
    let heading = name.chars().take(60).count() as f32 * 0.47;
    let widest = values.max().unwrap_or(0).min(60) as f32 * 0.482;
    (heading.max(widest) + 1.6).clamp(2.4, 25.6)
}

impl Grid {
    /// A fixed width per visible column keeps the heading and rows aligned as new rows enter the viewport.
    fn column_widths(&self) -> &[f32] {
        self.widths.get_or_init(|| {
            self.columns.iter().enumerate().skip(self.first_column).take(COLUMNS)
                .map(|(column, heading)| {
                    column_width(&heading.name, self.rows.iter().map(|row| {
                        row.get(column).and_then(Option::as_deref).map_or(4, |text| text.chars().take(60).count())
                    }))
                })
                .collect()
        })
    }

    fn show_columns(&mut self, start: usize) {
        if start < self.columns.len() && start != self.first_column {
            self.first_column = start;
            self.widths.take();
            self.columns_scroll.set_offset(gpui::Point::default());
        }
    }
}

fn matches_field(heading: &ConsoleColumn, needle: &str) -> bool {
    needle.is_empty() || heading.name.to_lowercase().contains(needle) || heading.type_name.to_lowercase().contains(needle)
}

impl SqlConsole {
    /// What a result is called in its tab and its messages: a table's one result is its preview.
    fn result_title(&self, index: usize) -> String {
        if self.table_id.is_some() { tr("Preview").into() } else { message("Result {0}", &[&(index + 1)]) }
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
                Outcome::Canceled => Some(message("{0} · Canceled", &[&self.result_title(index)])),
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
        tabs = tabs.child(self.result_tab(messages_tab, tr("Messages").into(), None, cx));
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
                    section.child(outcome(tr("No rows.").into(), foreground))
                })
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .min_w_0()
                        .flex()
                        .child(self.grid_view(grid, cx)),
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
            (Some(Outcome::Canceled), _) => section.child(outcome(tr("Canceled").into(), foreground)),
            (None, _) if previewing && self.phase == Phase::Running => {
                section.child(outcome(tr("Loading rows…").into(), foreground))
            }
            _ => section.child(div().text_color(muted)),
        }
    }

    fn grid_view(&self, grid: &Grid, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let (muted, border, mono, ground) = (theme.muted_foreground, theme.border, ui::mono(cx), theme.background);
        let (head, hover, chosen, primary) = (theme.muted, theme.muted, ui::selected(cx), theme.primary);
        let line = border.opacity(0.6);
        let widths = grid.column_widths();
        let digits = format::count(grid.count).len();
        let number = (digits as f32 * 0.48 + 1.333333).max(2.533333);
        let total = number + widths.iter().sum::<f32>();
        // The row numbers stay at the grid's left edge while its columns scroll sideways, as the web grid's sticky column does: each
        // is drawn last in its row, over the cells, moved right by as much as the grid has scrolled.
        // The offset is clamped to the grid's width once it has been laid out.
        let (offset, most) = (grid.columns_scroll.offset().x, grid.columns_scroll.max_offset().width);
        let scrolled = if most > px(0.) { (-offset).clamp(px(0.), most) } else { (-offset).max(px(0.)) };
        let number_cell = move |cell: Div| {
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
            .children(widths.iter().enumerate().map(|(i, &width)| {
                let column = grid.first_column + i;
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
        // GPUI requests only the rows that intersect the viewport, plus a row to measure.
        let mut row_area = gpui::uniform_list(
            "sql-grid-rows",
            grid.rows.len(),
            cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                let Some(grid) = this.grid().filter(|g| (g.result_id, g.offset) == displayed) else {
                    return Vec::new();
                };
                let widths = grid.column_widths();
                range.map(|index| {
                    let row = &grid.rows[index];
                    let selected = grid.selected_row == Some(index);
                    div()
                        .id(ElementId::NamedInteger("sql-row".into(), index as u64))
                        .group("sql-row")
                        .flex_none()
                        .w_full()
                        .h(rems(1.8))
                        .relative()
                        .flex()
                        .border_b_1()
                        .border_color(line)
                        .line_height(rems(1.2))
                        .when(selected, |row| row.bg(chosen))
                        .when(!selected, |row| row.hover(move |row| row.bg(hover)))
                        .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                            if let Some(grid) = this
                                .grid_mut()
                                .filter(|grid| (grid.result_id, grid.offset) == displayed)
                            {
                                grid.select_row(index, event.modifiers().shift || event.click_count() >= 2);
                                this.grid_focus.focus(window);
                            }
                            cx.notify();
                        }))
                        .child(div().w(rems(number)).flex_none())
                        .children(widths.iter().enumerate().map(|(i, &width)| {
                            let column = grid.first_column + i;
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
                                .when(selected, |cell| cell.bg(chosen).border_l_2().border_color(primary).text_color(primary))
                                .when(!selected, |cell| cell.bg(ground).group_hover("sql-row", move |cell| cell.bg(hover)))
                                .child(format::count(grid.offset as u64 + index as u64 + 1)),
                        )
                }).collect()
            }),
        )
        .flex_1()
        .min_h_0()
        .w_full()
        .track_scroll(grid.rows_scroll.clone());
        let mut grid_area = div()
            .id("sql-grid")
            .flex_1()
            .min_w_0()
            .min_h_0()
            .overflow_x_scroll()
            .track_scroll(&grid.columns_scroll)
            .track_focus(&self.grid_focus)
            .border_1()
            .border_color(gpui::transparent_black())
            .focus(|style| style.border_color(primary.opacity(0.55)))
            .on_key_down(cx.listener(Self::grid_key_down));
        // A vertical wheel turn scrolls the rows only, and a sideways one the columns only.
        grid_area.style().restrict_scroll_to_axis = Some(true);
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
            pager
                .child(message(if grid.count == 1 { "{0} row in preview" } else { "{0} rows in preview" }, &[&format::count(grid.count)]))
                .child(message("Limit {0}", &[&TABLE_ROWS]))
        } else {
            let range = message("Rows {0}–{1} of {2}", &[&format::count(first), &format::count(shown), &format::count(grid.count)]);
            let (count, size, current) = (grid.count, grid.page_size, grid.offset);
            if count > size && size > 0 {
                let view = cx.weak_entity();
                let displayed = (self.generation, grid.result_id);
                let focus = self.grid_focus.clone();
                pager.child(
                    pager_button("jump-to-page", "chevron-down", range, true)
                        .disabled(!live)
                        .tooltip(tr("Jump to page"))
                        .dropdown_menu_with_anchor(Corner::BottomLeft, move |menu: PopupMenu, _, _| {
                            let mut menu = menu.scrollable(true).action_context(focus.clone());
                            for offset in (0..count).step_by(size as usize) {
                                let view = view.clone();
                                let label = format!("{}–{}", format::count(offset + 1), format::count((offset + size).min(count)));
                                menu = menu.item(PopupMenuItem::new(label).checked(offset == current).on_click(move |_, window, cx| {
                                    let _ = view.update(cx, |this, cx| {
                                        if this.grid().is_some_and(|g| (this.generation, g.result_id) == displayed) {
                                            this.go_to_row(offset, window, cx);
                                        }
                                    });
                                }));
                            }
                            menu
                        }),
                )
            } else {
                pager.child(range)
            }
        };
        pager = pager.children(truncation(truncated, grid.count));
        let wide = grid.columns.len() > COLUMNS;
        if wide {
            pager = pager.child(message("Columns {0}–{1} of {2}", &[&(grid.first_column + 1), &(grid.first_column + COLUMNS).min(grid.columns.len()), &grid.columns.len()]));
        }
        pager = pager.child(div().flex_1());
        if wide {
            pager = pager
                .child(
                    pager_button("earlier-columns", "chevron-left", tr("Earlier columns"), false)
                        .disabled(grid.first_column == 0)
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(grid) = this.grid_mut() {
                                grid.show_columns(grid.first_column.saturating_sub(COLUMNS));
                            }
                            cx.notify();
                        })),
                )
                .child(
                    pager_button("later-columns", "chevron-right", tr("Later columns"), true)
                        .disabled(grid.first_column + COLUMNS >= grid.columns.len())
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(grid) = this.grid_mut() {
                                grid.show_columns(grid.first_column + COLUMNS);
                            }
                            cx.notify();
                        })),
                );
        }
        let view = cx.entity().downgrade();
        let kept = truncated.map(|_| message("Exports the {0} rows Lunport kept.", &[&format::count(grid.count)]));
        if !previewing && grid.count > grid.page_size {
            let previous = grid.offset.saturating_sub(grid.page_size);
            pager = pager
                .child(
                    pager_button("prev-rows", "chevron-left", tr("Previous"), false)
                        .disabled(!live || grid.offset == 0)
                        .on_click(cx.listener(move |this, _, window, cx| this.go_to_row(previous, window, cx))),
                )
                .child(
                    pager_button("next-rows", "chevron-right", tr("Next"), true)
                        .disabled(!live || shown >= grid.count)
                        .on_click(cx.listener(move |this, _, window, cx| this.go_to_row(shown, window, cx))),
                );
        }
        pager
            .child(
                pager_button("row-details", "panel-right", tr("Details"), false)
                    .selected(grid.details && grid.selected_row.is_some())
                    .disabled(grid.rows.is_empty())
                    .tooltip(tr("Space toggles details · ↑ ↓ move between rows"))
                    .on_click(cx.listener(|this, _, window, cx| this.toggle_details(window, cx))),
            )
            .child(
                pager_button("export-result", "download", tr("Export"), false)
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
            return section.child(say(tr("Column metadata is unavailable.")));
        };
        if relation.columns.is_empty() {
            return section.child(say(tr("No columns.")));
        }
        let rows: Vec<[String; 3]> = relation
            .columns
            .iter()
            .map(|column| {
                let key = if column.primary_key { tr("Primary key") } else { "" };
                [format::block(&column.name, None), format::block(&column.type_name, None), key.to_owned()]
            })
            .collect();
        let headings = [tr("Column"), tr("Type"), tr("Key")];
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
    pub(super) fn details(&self, cx: &mut Context<Self>) -> Option<Div> {
        let grid = self.grid()?;
        let index = grid.selected_row.filter(|_| grid.details)?;
        let row = grid.rows.get(index)?;
        let theme = cx.theme();
        let (border, muted, card, mono) = (theme.border, theme.muted_foreground, theme.group_box, ui::mono(cx));
        let displayed = (grid.result_id, grid.offset);
        let filter = self.field_filter.read(cx).value().trim().to_lowercase();
        let columns = grid.columns.iter().zip(row).enumerate()
            .filter(|(_, (heading, _))| matches_field(heading, &filter));
        let fields = columns.map(|(column, (heading, value))| {
            let name = format::line(&heading.name, GRID_CHARS);
            let full = grid.expanded == Some(column);
            let json = matches!(heading.type_name.as_str(), "json" | "jsonb");
            let formatted = value.as_deref().filter(|_| json).and_then(format::json);
            let shown = formatted.as_deref().or(value.as_deref());
            let long = shown.is_some_and(|text| text.chars().nth(format::CELL_CHARS).is_some());
            let quiet = |text: &'static str| div().italic().text_color(muted).child(text);
            let body: AnyElement = match shown {
                None => quiet("NULL").into_any_element(),
                Some("") => quiet(tr("Empty string")).into_any_element(),
                Some(text) => div()
                    .id(ElementId::NamedInteger("record-value".into(), column as u64))
                    .when(full, |value| value.max_h(rems(24.)).overflow_y_scroll())
                    .font_family(mono.clone())
                    .when(json, |value| value.p(rems(0.5)).bg(cx.theme().background).rounded(rems(0.3)))
                    .child(format::block(text, (!full).then_some(format::CELL_CHARS)))
                    .into_any_element(),
            };
            div()
                .flex_none()
                .flex()
                .flex_col()
                .gap(rems(0.125))
                .px(rems(0.8))
                .py(rems(0.375))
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
                                .id(ElementId::named_usize("record-column", column))
                                .max_w(relative(0.7))
                                .truncate()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(name.clone())
                                .tooltip(move |window, cx| gpui_component::tooltip::Tooltip::new(name.clone()).build(window, cx)),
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
                                        tr("Copy value"),
                                    )
                                    .size(rems(1.6))
                                    .text_color(muted)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(Some(value)) = this
                                            .grid()
                                            .filter(|g| (g.result_id, g.offset) == displayed && g.selected_row == Some(index))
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
                                        if full { tr("Show less") } else { tr("Show full value") },
                                        cx,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(grid) = this
                                            .grid_mut()
                                            .filter(|g| (g.result_id, g.offset) == displayed && g.selected_row == Some(index))
                                        {
                                            grid.expanded = if grid.expanded == Some(column) { None } else { Some(column) };
                                        }
                                        cx.notify();
                                    })),
                                ),
                            )
                        }),
                )
        }).collect::<Vec<_>>();
        let current = grid.offset + index as u32;
        let navigate = |id: &'static str, icon, label, to: Option<u32>, cx: &mut Context<Self>| {
            ui::icon_button(id, icon, label)
                .size(rems(1.75))
                .disabled(to.is_none())
                .on_click(cx.listener(move |this, _, window, cx| {
                    if let Some(to) = to
                        && this.grid().is_some_and(|grid| {
                            (grid.result_id, grid.offset, grid.selected_row) == (displayed.0, displayed.1, Some(index))
                        })
                    {
                        this.go_to_row(to, window, cx);
                    }
                }))
        };
        Some(
            div()
                .w(relative(0.38))
                .min_w(rems(15.))
                .max_w(rems(34.))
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
                                .flex_1().min_w_0().truncate()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(message("Row {0}", &[&format::count(grid.offset as u64 + index as u64 + 1)])),
                        )
                        .child(navigate("previous-record", "chevron-up", tr("Previous row"), current.checked_sub(1), cx))
                        .child(navigate("next-record", "chevron-down", tr("Next row"), (current + 1 < grid.count).then_some(current + 1), cx))
                        .child(
                            ui::icon_button("close-row-details", "close", tr("Close row details"))
                                .size(rems(1.866667))
                                .text_color(muted)
                                .on_click(cx.listener(|this, _, window, cx| this.toggle_details(window, cx))),
                        ),
                )
                .child(
                    div().flex_none().p(rems(0.6)).child(
                        gpui_component::input::Input::new(&self.field_filter).cleanable(true)
                            .h(rems(1.9)).text_size(rems(0.8))
                            .prefix(ui::icon("search").size(rems(0.875)).text_color(muted)),
                    ),
                )
                .child(
                    div()
                        .id(SharedString::from(format!("record-fields-{}-{}-{index}", grid.result_id, grid.offset)))
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .when(fields.is_empty(), |list| list.child(div().p(rems(0.8)).child(ui::hint(tr("No matching columns."), cx))))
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
    fn the_inspector_ignores_invalid_rows_and_collapses_the_previous_value() {
        let mut grid = Grid::new(
            vec![ConsoleColumn { name: "Metadata".into(), type_name: "jsonb".into() }],
            vec![vec![None], vec![Some("{}".into())]],
            1,
            6,
        );
        grid.offset = 2;
        assert!(matches_field(&grid.columns[0], "data"));
        assert!(matches_field(&grid.columns[0], "json"));
        assert!(!matches_field(&grid.columns[0], "other"));
        grid.select_row(0, false);
        assert!(!grid.details);
        grid.select_row(0, true);
        grid.expanded = Some(0);
        grid.select_row(1, false);
        assert!(grid.details);
        assert_eq!(grid.expanded, None);
        grid.select_row(2, true);
        assert_eq!(grid.selected_row, Some(1));
        assert_eq!(grid.offset, 2);
    }

    #[test]
    fn a_wide_page_sizes_only_its_column_group_and_resets_sideways_scrolling() {
        let columns = (0..=COLUMNS)
            .map(|i| ConsoleColumn { name: format!("c{i}"), type_name: "text".into() })
            .collect();
        let mut rows = vec![vec![None; COLUMNS + 1]; 200];
        rows[199][COLUMNS] = Some("資料".repeat(100_000));
        let mut grid = Grid::new(columns, rows, 1, 200);
        assert_eq!(grid.column_widths().len(), COLUMNS);
        grid.columns_scroll.set_offset(gpui::point(px(-250.), px(0.)));
        grid.show_columns(COLUMNS);
        assert_eq!(grid.columns_scroll.offset().x, px(0.));
        assert_eq!(grid.column_widths(), &[25.6]);
        grid.show_columns(0);
        assert_eq!(grid.column_widths().len(), COLUMNS);
    }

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
