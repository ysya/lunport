//! Result navigation addresses rows in the retained result. Only the current page is held by the grid.
use super::*;
use gpui::{EntityInputHandler, KeyDownEvent, ScrollStrategy, point, px};

impl Grid {
    pub(super) fn new(columns: Vec<ConsoleColumn>, rows: Vec<Vec<Option<String>>>, result_id: u32, count: u32) -> Self {
        Self {
            columns,
            page_size: rows.len() as u32,
            rows,
            result_id,
            count,
            offset: 0,
            first_column: 0,
            columns_scroll: gpui::ScrollHandle::new(),
            rows_scroll: gpui::UniformListScrollHandle::new(),
            widths: Default::default(),
            selected_row: None,
            details: false,
            expanded: None,
        }
    }

    pub(super) fn select_row(&mut self, index: usize, open: bool) {
        if index < self.rows.len() {
            let upward = index <= self.viewport().0;
            if self.selected_row != Some(index) {
                self.expanded = None;
            }
            self.selected_row = Some(index);
            self.details |= open;
            self.rows_scroll.scroll_to_item(
                index,
                if upward {
                    ScrollStrategy::Top
                } else {
                    ScrollStrategy::Bottom
                },
            );
        }
    }

    /// Load at most one page, including for Home, End and jumps over many pages.
    fn select_absolute(
        &mut self,
        target: u32,
        fetch: impl FnOnce(u32) -> Result<Vec<Vec<Option<String>>>, String>,
    ) -> Result<(), String> {
        if target >= self.count || self.page_size == 0 {
            return Ok(());
        }
        let offset = target / self.page_size * self.page_size;
        let index = (target - offset) as usize;
        let changed = offset != self.offset;
        if changed {
            let rows = fetch(offset)?;
            if index >= rows.len() {
                return Ok(());
            }
            self.offset = offset;
            self.rows = rows;
            self.widths.take();
            self.expanded = None;
        }
        self.select_row(index, false);
        if changed {
            self.rows_scroll.scroll_to_item_strict(index, ScrollStrategy::Top);
        }
        Ok(())
    }

    /// The first visible row and the number of whole rows that fit in one screen.
    fn viewport(&self) -> (usize, u32) {
        let scroll = self.rows_scroll.0.borrow();
        let Some(size) = scroll.last_item_size else {
            return (0, 1);
        };
        if self.rows.is_empty() || size.contents.height <= px(0.) {
            return (0, 1);
        }
        let height = size.contents.height / self.rows.len() as f32;
        let first = (-scroll.base_handle.offset().y / height).floor() as usize;
        let visible = (size.item.height / height).floor() as u32;
        (first.min(self.rows.len() - 1), visible.max(1))
    }

    fn key_target(&self, key: &str) -> Option<u32> {
        let last = self.count.checked_sub(1)?;
        let (first, visible) = self.viewport();
        let current = self.offset + self.selected_row.unwrap_or(first) as u32;
        let step = u32::from(self.selected_row.is_some());
        match key {
            "home" => Some(0),
            "end" => Some(last),
            "up" => Some(current.saturating_sub(step)),
            "down" => Some((current + step).min(last)),
            "pageup" => Some(current.saturating_sub(visible)),
            "pagedown" => Some((current + visible).min(last)),
            _ => None,
        }
    }
}

impl SqlConsole {
    pub(super) fn go_to_row(&mut self, target: u32, window: &mut Window, cx: &mut Context<Self>) {
        let Some(grid) = self.results.get_mut(self.selected).and_then(|tab| tab.grid.as_mut()) else {
            return;
        };
        let result = grid.result_id;
        if let Err(error) = grid.select_absolute(target, |offset| {
            #[cfg(debug_assertions)]
            if self.fixture.is_some() {
                return Ok(preview::orders_page(offset));
            }
            self.core.sql().page(&self.id, result, offset)
        }) {
            self.status = error;
        }
        self.grid_focus.focus(window);
        cx.notify();
    }

    pub(super) fn toggle_details(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(grid) = self.grid_mut() {
            if grid.details {
                grid.details = false;
            } else {
                grid.select_row(grid.selected_row.unwrap_or_else(|| grid.viewport().0), true);
            }
            self.grid_focus.focus(window);
            cx.notify();
        }
    }

    /// Tab can indent SQL. F6 reaches the grid without changing the editor selection or consuming composition keys.
    pub(super) fn focus_results(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if event.keystroke.key != "f6"
            || event.keystroke.modifiers.modified()
            || event.is_held
            || window.default_prevented()
            || self.grid().is_none_or(|grid| grid.rows.is_empty())
        {
            return;
        }
        if self.grid_focus.is_focused(window) && self.table_id.is_none() {
            self.editor.read(cx).focus_handle(cx).focus(window);
        } else if self.table_focus.is_focused(window)
            || (self.editor.read(cx).focus_handle(cx).is_focused(window)
                && self
                    .editor
                    .update(cx, |editor, cx| editor.marked_text_range(window, cx).is_none()))
        {
            self.grid_focus.focus(window);
            if let Some(grid) = self.grid_mut() {
                grid.select_row(grid.selected_row.unwrap_or_else(|| grid.viewport().0), false);
            }
        } else {
            return;
        }
        window.prevent_default();
        cx.stop_propagation();
        cx.notify();
    }

    pub(super) fn grid_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if !self.grid_focus.is_focused(window) || event.keystroke.modifiers.modified() || window.default_prevented() {
            return;
        }
        let Some(grid) = self.grid() else { return };
        match event.keystroke.key.as_str() {
            "escape" if self.running_here() && !event.is_held => self.cancel(cx),
            "escape" if grid.details && !event.is_held => self.toggle_details(window, cx),
            "space" if !grid.rows.is_empty() => {
                if !event.is_held {
                    self.toggle_details(window, cx);
                }
            }
            "left" | "right" => {
                let scroll = &grid.columns_scroll;
                let direction = if event.keystroke.key == "left" { 1. } else { -1. };
                let x = scroll.offset().x + scroll.bounds().size.width * (0.75 * direction);
                scroll.set_offset(point(x.clamp(-scroll.max_offset().width, px(0.)), px(0.)));
                cx.notify();
            }
            key => {
                let Some(target) = grid.key_target(key) else { return };
                self.go_to_row(target, window, cx);
            }
        }
        window.prevent_default();
        cx.stop_propagation();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(offset: u32, count: u32) -> Vec<Vec<Option<String>>> {
        (offset..(offset + 200).min(count))
            .map(|i| vec![Some((i + 1).to_string())])
            .collect()
    }

    fn result(count: u32) -> Grid {
        Grid::new(
            vec![ConsoleColumn {
                name: "id".into(),
                type_name: "int8".into(),
            }],
            page(0, count),
            1,
            count,
        )
    }

    #[test]
    fn arrows_cross_both_page_edges_without_closing_the_inspector() {
        let mut grid = result(201);
        grid.select_row(199, true);
        grid.expanded = Some(0);
        grid.widths.set(vec![5.]).unwrap();
        let next = grid.key_target("down").unwrap();
        assert_eq!(next, 200);
        grid.select_absolute(next, |offset| Ok(page(offset, 201))).unwrap();
        assert_eq!((grid.offset, grid.selected_row, grid.rows.len()), (200, Some(0), 1));
        assert_eq!(grid.rows[0][0].as_deref(), Some("201"));
        assert!(grid.details);
        assert!(grid.expanded.is_none());
        assert!(grid.widths.get().is_none());
        assert_eq!(grid.key_target("down"), Some(200));

        let previous = grid.key_target("up").unwrap();
        grid.select_absolute(previous, |offset| Ok(page(offset, 201))).unwrap();
        assert_eq!((grid.offset, grid.selected_row), (0, Some(199)));
        assert!(grid.details);
        assert_eq!(grid.page_size, 200);
    }

    #[test]
    fn jumping_to_the_last_of_ten_thousand_rows_reads_only_the_target_page() {
        let mut grid = result(10_000);
        grid.select_row(199, true);
        grid.expanded = Some(0);
        let last = grid.key_target("end").unwrap();
        grid.select_absolute(last, |offset| {
            assert_eq!(offset, 9800);
            Ok(page(offset, 10_000))
        })
        .unwrap();
        assert_eq!((grid.offset, grid.selected_row), (9800, Some(199)));
        assert_eq!(grid.rows[199][0].as_deref(), Some("10000"));
        assert!(grid.expanded.is_none());
        grid.select_absolute(9800, |_| panic!("already on this page")).unwrap();
        assert_eq!(grid.selected_row, Some(0));
        let first = grid.key_target("home").unwrap();
        grid.select_absolute(first, |offset| Ok(page(offset, 10_000))).unwrap();
        assert_eq!((grid.offset, grid.selected_row), (0, Some(0)));
        assert_eq!(grid.key_target("up"), Some(0));
    }

    #[test]
    fn a_missing_page_preserves_the_current_selection_and_value() {
        let mut grid = result(401);
        grid.select_row(5, true);
        grid.expanded = Some(0);
        assert!(
            grid.select_absolute(400, |_| Err("Result no longer available".into()))
                .is_err()
        );
        grid.select_absolute(400, |_| Ok(Vec::new())).unwrap();
        grid.select_absolute(401, |_| panic!("outside retained rows")).unwrap();
        assert_eq!((grid.offset, grid.selected_row, grid.expanded), (0, Some(5), Some(0)));
        assert_eq!(grid.rows[5][0].as_deref(), Some("6"));
        assert!(grid.details);
    }

    #[test]
    fn empty_and_single_row_results_do_not_request_another_page() {
        for count in 0..=1 {
            let mut grid = result(count);
            for key in ["home", "end", "up", "down", "pageup", "pagedown"] {
                assert_eq!(grid.key_target(key), (count == 1).then_some(0));
            }
            grid.select_absolute(0, |_| panic!("no page to fetch")).unwrap();
            assert_eq!(grid.selected_row, (count == 1).then_some(0));
        }
    }
}
