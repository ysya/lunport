use super::{CellPosition, TerminalScreen};
use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchMatch {
    start: (usize, u16),
    end: (usize, u16),
}

impl TerminalScreen {
    /// Match rendered cells, joining soft wraps while keeping hard line breaks separate.
    pub fn search(&mut self, query: &str) -> Vec<SearchMatch> {
        let needle = query.to_lowercase();
        let mut matches = Vec::new();
        if needle.is_empty() {
            return matches;
        }
        let base = if self.screen().alternate_screen() {
            0
        } else {
            self.parser.callbacks().discarded_rows
        };
        let screen = self.parser.screen_mut();
        let saved = screen.scrollback();
        let history = screen.scrollback_len();
        let (rows, cols) = screen.size();
        let last = history + usize::from(rows.get()) - 1;
        let mut line = String::new();
        let mut cells = Vec::new();

        for index in 0..=last {
            screen.set_scrollback(history.saturating_sub(index));
            let row = index.saturating_sub(history) as u16;
            let wrapped = screen.row_wrapped(row);
            let columns = if wrapped {
                cols.get()
            } else {
                (0..cols.get())
                    .rev()
                    .find(|&col| screen.cell(row, col).is_some_and(vt100::Cell::has_contents))
                    .map_or(0, |col| col + 1)
            };
            for col in 0..columns {
                let Some(cell) = screen.cell(row, col) else {
                    continue;
                };
                if cell.is_wide_continuation() {
                    continue;
                }
                let width = if cell.is_wide() { 2 } else { 1 };
                cells.push((line.len(), base + index, col, width));
                if cell.has_contents() {
                    line.extend(cell.contents().chars().flat_map(char::to_lowercase));
                } else {
                    line.push(' ');
                }
            }
            if !wrapped || index == last {
                for (start, text) in line.match_indices(&needle) {
                    let first = cells.partition_point(|cell| cell.0 <= start) - 1;
                    let last = cells.partition_point(|cell| cell.0 < start + text.len()) - 1;
                    let (_, row, col, _) = cells[first];
                    let (_, end_row, end_col, width) = cells[last];
                    matches.push(SearchMatch {
                        start: (row, col),
                        end: (end_row, end_col.saturating_add(width)),
                    });
                }
                line.clear();
                cells.clear();
            }
        }
        screen.set_scrollback(saved);
        matches
    }

    pub fn reveal_match(&mut self, hit: SearchMatch) {
        let top = self.viewport_top();
        let last = top + usize::from(self.screen().size().0.get()) - 1;
        if hit.start.0 < top || hit.end.0 > last {
            let live_top = top + self.screen().scrollback();
            self.parser
                .screen_mut()
                .set_scrollback(live_top.saturating_sub(hit.start.0));
            self.selection = None;
        }
    }

    pub fn visible_match(&self, hit: SearchMatch) -> Option<Range<CellPosition>> {
        let top = self.viewport_top();
        let (rows, cols) = self.screen().size();
        let last = top + usize::from(rows.get()) - 1;
        if hit.end.0 < top || hit.start.0 > last {
            return None;
        }
        let start = if hit.start.0 < top {
            (0, 0)
        } else {
            ((hit.start.0 - top) as u16, hit.start.1)
        };
        let end = if hit.end.0 > last {
            (rows.get() - 1, cols.get())
        } else {
            ((hit.end.0 - top) as u16, hit.end.1)
        };
        Some(start..end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_wrapped_rendered_unicode_in_history_and_restores_view() {
        let mut term = TerminalScreen::new(2.try_into().unwrap(), 5.try_into().unwrap());
        term.write("ab中X\x1b[31mÉ\x1b[0m\r\nplain\r\nlast\r\n".as_bytes());
        let hits = term.search("中xé");
        assert_eq!(hits.len(), 1);
        assert_eq!(term.screen().scrollback(), 0);
        term.reveal_match(hits[0]);
        assert_eq!(term.visible_match(hits[0]), Some((0, 2)..(1, 1)));
        let scroll = term.screen().scrollback();
        assert!(term.search("éplain").is_empty());
        assert_eq!(term.screen().scrollback(), scroll);
    }

    #[test]
    fn counts_distinct_matches_and_only_searches_current_buffer() {
        let mut term = TerminalScreen::new(2.try_into().unwrap(), 12.try_into().unwrap());
        term.write(b"test TEST");
        let hits = term.search("Test");
        assert_eq!(hits.len(), 2);
        assert_eq!(term.visible_match(hits[1]), Some((0, 5)..(0, 9)));
        term.write(b"\x1b[?1049h");
        assert!(term.search("test").is_empty());
        term.write(b"\x1b[?1049l");
        assert_eq!(term.search("test"), hits);
    }
}
