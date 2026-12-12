pub mod colors;
#[cfg(feature = "desktop")]
pub mod symbols;
mod terminal_search;
pub use terminal_search::SearchMatch;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{num::NonZeroU16, rc::Rc};
use vt100::Parser;

/// Leave the platform's window-close callback before asking it to quit.
#[cfg(feature = "desktop")]
pub fn quit_after_last_window(cx: &mut gpui::App) {
    quit_after_last_window_if(cx, |_| true);
}

#[cfg(feature = "desktop")]
pub fn quit_after_last_window_if(cx: &mut gpui::App, should_quit: fn(&gpui::App) -> bool) {
    cx.on_window_closed(move |cx| {
        if cx.windows().is_empty() {
            cx.spawn(async move |cx| {
                let _ = cx.update(|cx| {
                    if cx.windows().is_empty() && should_quit(cx) {
                        cx.quit();
                    }
                });
            })
            .detach();
        }
    })
    .detach();
}

pub const DEMO: &str = include_str!("../../tests/browser/fixtures/ubuntu-vim-startup.json");
pub const MAX_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TERMINAL_COLUMNS: u16 = 4096;
const BYTES_PER_FRAME: usize = 16 * 1024;
pub const HISTORY_CELL_BYTES: usize = 8 * 1024 * 1024;

#[derive(Deserialize)]
struct Recording {
    captures: Vec<Capture>,
}

#[derive(Deserialize)]
struct Capture {
    editor: String,
    rows: NonZeroU16,
    cols: NonZeroU16,
    chunks: Vec<String>,
}

struct Stream {
    name: String,
    rows: NonZeroU16,
    cols: NonZeroU16,
    chunks: Vec<Vec<u8>>,
}

pub type CellPosition = (u16, u16);

#[derive(Clone, Copy)]
pub struct Selection {
    anchor: CellPosition,
    head: CellPosition,
}

impl Selection {
    pub fn range(&self, screen: &vt100::Screen) -> std::ops::Range<CellPosition> {
        let (mut start, mut end) = (self.anchor.min(self.head), self.anchor.max(self.head));
        if start != end {
            // A pointer can land on either half of a double-width character.
            if screen
                .cell(start.0, start.1)
                .is_some_and(vt100::Cell::is_wide_continuation)
            {
                start.1 = start.1.saturating_sub(1);
            }
            if screen
                .cell(end.0, end.1)
                .is_some_and(vt100::Cell::is_wide_continuation)
            {
                end.1 += 1;
            }
        }
        start..end
    }
}

#[derive(Default)]
struct History {
    discarded_rows: usize,
}

impl vt100::Callbacks for History {
    fn on_scroll(&mut self, _: vt100::capture::RowContents<'_>, alternate: bool) {
        if !alternate {
            self.discarded_rows = self.discarded_rows.saturating_add(1);
        }
    }
}

/// The terminal state shared by recorded output and live SSH streams.
pub struct TerminalScreen {
    parser: Parser<History>,
    capacity_columns: NonZeroU16,
    /// The width the history row limit was sized for; a wider terminal needs a smaller limit.
    reserved_columns: NonZeroU16,
    history_bytes: usize,
    wheel_remainder: f32,
    selection: Option<Selection>,
}

/// Widths are reserved in steps, so dragging a window wider rebuilds the history only now and then.
const RESERVED_COLUMN_STEP: u16 = 16;
const MAX_HISTORY_ROWS: usize = 8192;

fn reserved_columns(cols: NonZeroU16, capacity_columns: NonZeroU16) -> NonZeroU16 {
    let stepped = cols
        .get()
        .checked_next_multiple_of(RESERVED_COLUMN_STEP)
        .and_then(NonZeroU16::new)
        .unwrap_or(NonZeroU16::MAX);
    stepped.min(capacity_columns).max(cols)
}

/// The most history rows whose cells fit the byte budget when every row is `reserved` cells wide.
fn history_rows(bytes: usize, reserved: NonZeroU16) -> usize {
    let row_bytes = usize::from(reserved.get()) * size_of::<vt100::Cell>();
    (bytes.min(HISTORY_CELL_BYTES) / row_bytes).min(MAX_HISTORY_ROWS)
}

impl TerminalScreen {
    pub fn new(rows: NonZeroU16, cols: NonZeroU16) -> Self {
        Self::with_history_budget(rows, cols, HISTORY_CELL_BYTES)
    }

    pub fn with_history_budget(rows: NonZeroU16, cols: NonZeroU16, bytes: usize) -> Self {
        Self::with_capacity_columns(
            rows,
            cols,
            cols.max(NonZeroU16::new(MAX_TERMINAL_COLUMNS).unwrap()),
            bytes,
        )
    }

    fn with_capacity_columns(
        rows: NonZeroU16,
        cols: NonZeroU16,
        capacity_columns: NonZeroU16,
        bytes: usize,
    ) -> Self {
        let capacity_columns = capacity_columns.max(cols);
        let reserved_columns = reserved_columns(cols, capacity_columns);
        Self {
            parser: Parser::new_with_callbacks(
                rows,
                cols,
                history_rows(bytes, reserved_columns),
                History::default(),
            ),
            capacity_columns,
            reserved_columns,
            history_bytes: bytes,
            wheel_remainder: 0.,
            selection: None,
        }
    }

    /// Keeps the history within its byte budget once the terminal is wider than the width
    /// its row limit was sized for.
    ///
    /// vt100 fixes the row limit when a parser is created, so a wider terminal gets a new
    /// parser with a smaller limit, filled from the old one: the newest history rows, the
    /// visible screen, the cursor and the input modes. A full-screen application hides the
    /// primary screen and its history from that copy and adds no history while it runs, so
    /// the rebuild waits until it leaves.
    fn fit_history(&mut self) -> bool {
        let (rows, cols) = self.screen().size();
        if cols <= self.reserved_columns || self.screen().alternate_screen() {
            return false;
        }
        let reserved = reserved_columns(cols, self.capacity_columns);
        self.parser.screen_mut().set_scrollback(0);
        let visible = self.screen().state_formatted();
        // With the visible rows erased, the full copy is the history followed by blank rows, so
        // replaying it leaves every history row above an empty screen whatever its width.
        self.parser.process(b"\x1b[m\x1b[2J");
        let mut history = String::new();
        // Writing to a `String` cannot fail.
        let _ = self.screen().write_contents_formatted_basic(
            &mut history,
            vt100::capture::BasicFormattedCaptureRange::Full(&mut Default::default()),
        );
        let mut parser = Parser::new_with_callbacks(
            rows,
            cols,
            history_rows(self.history_bytes, reserved),
            History {
                discarded_rows: self.parser.callbacks().discarded_rows,
            },
        );
        parser.process(history.replace('\n', "\r\n").as_bytes());
        // A history row that wrapped onto the screen has no line break after it.
        for _ in 0..rows.get() {
            if parser.screen().contents().is_empty() {
                break;
            }
            parser.process(b"\r\n");
        }
        parser.process(visible.as_bytes());
        self.parser = parser;
        self.reserved_columns = reserved;
        true
    }

    pub fn write(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let Some(mut selection) = self.selection else {
            self.parser.process(bytes);
            self.fit_history();
            return;
        };
        let old_top = self.viewport_top();
        let alternate = self.screen().alternate_screen();
        let text = self.selected_text();
        self.parser.process(bytes);
        let new_top = self.viewport_top();
        let row_in_view = |row: u16| {
            let row = old_top
                .checked_add(usize::from(row))?
                .checked_sub(new_top)?;
            (row < usize::from(self.screen().size().0.get())).then_some(row as u16)
        };
        self.selection = match (
            row_in_view(selection.anchor.0),
            row_in_view(selection.head.0),
        ) {
            (Some(anchor), Some(head)) if alternate == self.screen().alternate_screen() => {
                selection.anchor.0 = anchor;
                selection.head.0 = head;
                Some(selection)
            }
            _ => None,
        };
        if self.selection.is_some() && self.selected_text() != text {
            self.selection = None;
        }
        if self.fit_history() {
            self.selection = None;
        }
    }

    fn viewport_top(&self) -> usize {
        if self.screen().alternate_screen() {
            return 0;
        }
        self.parser
            .callbacks()
            .discarded_rows
            .saturating_add(self.screen().scrollback_len() - self.screen().scrollback())
    }

    pub fn resize(&mut self, rows: NonZeroU16, cols: NonZeroU16) {
        let cols = cols.min(self.capacity_columns);
        if self.screen().size() != (rows, cols) {
            self.selection = None;
            self.wheel_remainder = 0.;
            self.parser.set_size(rows, cols);
            self.fit_history();
        }
    }

    pub fn screen(&self) -> &vt100::Screen {
        self.parser.screen()
    }

    pub fn clear_selection(&mut self) {
        self.selection = None;
    }

    pub fn begin_selection(&mut self, cell: CellPosition) {
        self.selection = Some(Selection {
            anchor: cell,
            head: cell,
        });
    }

    pub fn extend_selection(&mut self, cell: CellPosition) -> bool {
        if let Some(selection) = &mut self.selection
            && selection.head != cell
        {
            selection.head = cell;
            return true;
        }
        false
    }

    pub fn selection(&self) -> Option<std::ops::Range<CellPosition>> {
        self.selection
            .map(|selection| selection.range(self.screen()))
    }

    pub fn selected_text(&self) -> Option<String> {
        let range = self.selection()?;
        let (from, to) = (range.start, range.end);
        let text = self.screen().contents_between(from.0, from.1, to.0, to.1);
        (!text.is_empty()).then_some(text)
    }

    pub fn scroll_lines(&mut self, delta: f32) -> bool {
        let screen = self.parser.screen_mut();
        let current = screen.scrollback();
        let history = screen.scrollback_len();
        if (current == 0 && delta < 0.) || (current == history && delta > 0.) {
            self.wheel_remainder = 0.;
            return false;
        }
        self.wheel_remainder += delta;
        let lines = self.wheel_remainder.trunc();
        self.wheel_remainder -= lines;
        screen.set_scrollback(current.saturating_add_signed(lines as isize));
        let moved = current != screen.scrollback();
        if moved {
            self.selection = None;
        }
        moved
    }
}

pub struct Pane {
    stream: Rc<Stream>,
    pub terminal: TerminalScreen,
    chunk: usize,
    offset: usize,
}

impl Pane {
    fn new(stream: Rc<Stream>) -> Self {
        Self {
            terminal: TerminalScreen::with_capacity_columns(
                stream.rows,
                stream.cols,
                stream.cols,
                HISTORY_CELL_BYTES,
            ),
            stream,
            chunk: 0,
            offset: 0,
        }
    }

    pub fn name(&self) -> &str {
        &self.stream.name
    }

    pub fn screen(&self) -> &vt100::Screen {
        self.terminal.screen()
    }

    fn advance(&mut self) -> bool {
        let Some(bytes) = self.stream.chunks.get(self.chunk) else {
            return false;
        };
        let end = (self.offset + BYTES_PER_FRAME).min(bytes.len());
        self.terminal.write(&bytes[self.offset..end]);
        self.offset = end;
        if end == bytes.len() {
            self.chunk += 1;
            self.offset = 0;
        }
        true
    }
}

pub struct Replay {
    pub panes: Vec<Pane>,
}

impl Replay {
    pub fn load(text: &str, four: bool) -> Result<Self, String> {
        if text.len() > MAX_CAPTURE_BYTES {
            return Err("Recording exceeds 16 MiB".into());
        }
        let recording: Recording = serde_json::from_str(text).map_err(|error| error.to_string())?;
        if !(1..=4).contains(&recording.captures.len()) {
            return Err("A recording must contain one to four captures".into());
        }
        let mut streams = Vec::new();
        for capture in recording.captures {
            if capture.rows.get() > 200 || capture.cols.get() > 400 {
                return Err("Capture exceeds 400 columns or 200 rows".into());
            }
            let chunks = capture
                .chunks
                .iter()
                .map(|chunk| STANDARD.decode(chunk))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| format!("Invalid capture bytes: {error}"))?;
            streams.push(Rc::new(Stream {
                name: capture.editor,
                rows: capture.rows,
                cols: capture.cols,
                chunks,
            }));
        }
        let count = if four { 4 } else { streams.len() };
        let panes = streams
            .iter()
            .cycle()
            .take(count)
            .map(|stream| Pane::new(stream.clone()))
            .collect();
        Ok(Self { panes })
    }

    pub fn advance(&mut self) -> bool {
        let mut changed = false;
        for pane in &mut self.panes {
            changed |= pane.advance();
        }
        changed
    }

    pub fn restart(&mut self) {
        for pane in &mut self.panes {
            *pane = Pane::new(pane.stream.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copying_reverse_and_wide_selections_uses_whole_glyphs_and_soft_wraps() {
        let chunks = [STANDARD.encode("中ab\r\n12345"), STANDARD.encode("\rX")];
        let text =
            serde_json::json!({"captures":[{"editor":"test","cols":4,"rows":3,"chunks":chunks}]})
                .to_string();
        let mut replay = Replay::load(&text, false).unwrap();
        replay.advance();
        let pane = &mut replay.panes[0].terminal;
        pane.begin_selection((0, 1));
        assert!(pane.selected_text().is_none());
        pane.extend_selection((0, 0));
        assert_eq!(pane.selected_text().as_deref(), Some("中"));
        pane.begin_selection((2, 1));
        pane.extend_selection((0, 1));
        assert_eq!(pane.selected_text().as_deref(), Some("中ab\n12345"));
        replay.advance();
        assert!(replay.panes[0].terminal.selected_text().is_none());
    }

    #[test]
    fn selected_history_tracks_eviction_and_never_copies_a_replacement_row() {
        let mut terminal = TerminalScreen::new(2.try_into().unwrap(), 8.try_into().unwrap());
        terminal.parser = Parser::new_with_callbacks(
            2.try_into().unwrap(),
            8.try_into().unwrap(),
            2,
            History::default(),
        );
        terminal.write(b"aaaa\r\naaaa\r\ncccc\r\ndddd");
        assert!(terminal.scroll_lines(2.));
        terminal.begin_selection((1, 0));
        terminal.extend_selection((1, 4));
        terminal.write(b"\r\neeee");
        assert_eq!(terminal.selection(), Some((0, 0)..(0, 4)));
        assert_eq!(terminal.selected_text().as_deref(), Some("aaaa"));
        terminal.write(b"\r\nffff");
        assert!(terminal.selection().is_none());
    }

    #[test]
    fn a_new_terminal_reserves_the_selected_history_budget() {
        let rows = NonZeroU16::new(2).unwrap();
        let cols = NonZeroU16::new(80).unwrap();
        let small = TerminalScreen::with_history_budget(rows, cols, 1024 * 1024);
        let standard = TerminalScreen::new(rows, cols);
        assert!(small.screen().scrollback_capacity() > 0);
        assert!(small.screen().scrollback_capacity() < standard.screen().scrollback_capacity());
    }

    #[test]
    fn history_rows_are_sized_for_the_terminal_width_rather_than_the_widest_resize() {
        let terminal = TerminalScreen::new(24.try_into().unwrap(), 80.try_into().unwrap());
        assert_eq!(
            terminal.screen().scrollback_capacity(),
            HISTORY_CELL_BYTES / (80 * size_of::<vt100::Cell>())
        );
    }

    #[test]
    fn widening_past_the_reserved_width_keeps_recent_history_and_terminal_state() {
        let rows = NonZeroU16::new(3).unwrap();
        let budget = 64 * 1024;
        let mut terminal =
            TerminalScreen::with_history_budget(rows, 80.try_into().unwrap(), budget);
        for line in 0..40 {
            terminal.write(format!("line {line}\r\n").as_bytes());
        }
        terminal.write(b"\x1b[31mred\x1b[?2004h\x1b[?1h");
        let narrow = terminal.screen().scrollback_capacity();
        let contents = terminal.screen().contents();
        let cursor = terminal.screen().cursor_position();

        terminal.resize(rows, 200.try_into().unwrap());

        let screen = terminal.screen();
        let capacity = screen.scrollback_capacity();
        assert!((1..narrow).contains(&capacity));
        assert!(capacity * 200 * size_of::<vt100::Cell>() <= budget);
        assert_eq!(screen.scrollback_len(), capacity);
        assert_eq!(screen.contents(), contents);
        assert_eq!(screen.cursor_position(), cursor);
        assert_eq!(screen.cell(2, 0).unwrap().fgcolor(), vt100::Color::Idx(1));
        assert!(screen.bracketed_paste());
        assert!(screen.application_cursor());
        assert!(terminal.scroll_lines(1.));
        assert_eq!(terminal.screen().contents(), "line 37\nline 38\nline 39");
        assert!(terminal.scroll_lines(f32::MAX));
        let oldest = 38 - capacity;
        assert!(
            terminal
                .screen()
                .contents()
                .starts_with(&format!("line {oldest}\n"))
        );
    }

    #[test]
    fn widening_inside_an_alternate_screen_keeps_the_primary_history() {
        let rows = NonZeroU16::new(2).unwrap();
        let budget = 64 * 1024;
        let mut terminal =
            TerminalScreen::with_history_budget(rows, 80.try_into().unwrap(), budget);
        terminal.write(b"one\r\ntwo\r\nthree\x1b[?1049hVim");

        terminal.resize(rows, 200.try_into().unwrap());
        assert_eq!(terminal.screen().contents(), "Vim");

        terminal.write(b"\x1b[?1049l");
        let capacity = terminal.screen().scrollback_capacity();
        assert!(capacity > 0);
        assert!(capacity * 200 * size_of::<vt100::Cell>() <= budget);
        assert_eq!(terminal.screen().contents(), "two\nthree");
        assert!(terminal.scroll_lines(1.));
        assert_eq!(terminal.screen().contents(), "one\ntwo");
    }

    #[test]
    fn a_line_wrapped_from_history_onto_the_screen_survives_widening() {
        let rows = NonZeroU16::new(2).unwrap();
        let mut terminal =
            TerminalScreen::with_history_budget(rows, 8.try_into().unwrap(), 64 * 1024);
        terminal.write(b"aaaaaaaabbbb\r\ncc");
        assert_eq!(terminal.screen().scrollback_len(), 1);

        terminal.resize(rows, 40.try_into().unwrap());

        assert_eq!(terminal.screen().contents(), "bbbb\ncc");
        assert_eq!(terminal.screen().scrollback_len(), 1);
        assert!(terminal.scroll_lines(1.));
        assert_eq!(terminal.screen().contents(), "aaaaaaaa\nbbbb");
    }

    #[test]
    fn widening_a_live_terminal_keeps_history_within_the_cell_budget() {
        let rows = NonZeroU16::new(2).unwrap();
        let mut terminal = TerminalScreen::new(rows, NonZeroU16::new(80).unwrap());
        for width in [1000, MAX_TERMINAL_COLUMNS] {
            terminal.resize(rows, NonZeroU16::new(width).unwrap());
            let capacity = terminal.screen().scrollback_capacity();
            for _ in 0..capacity + 3 {
                terminal.write(b"line\r\n");
            }
            assert_eq!(terminal.screen().scrollback_len(), capacity);
            assert!(capacity * usize::from(width) * size_of::<vt100::Cell>() <= HISTORY_CELL_BYTES);
        }
    }

    #[test]
    fn scrollback_tracks_output_per_pane_and_restores_history_after_vim() {
        let chunks = [
            b"one\r\ntwo\r\nthree".as_slice(),
            b"\r\nfour",
            b"\x1b[?1049hVim",
            b"\x1b[?1049l",
        ];
        let text = serde_json::json!({"captures":[{"editor":"test","cols":12,"rows":2,"chunks":chunks.map(|c| STANDARD.encode(c))}]}).to_string();
        let mut replay = Replay::load(&text, true).unwrap();
        assert!(replay.advance());
        assert!(!replay.panes[0].terminal.scroll_lines(0.5));
        assert!(replay.panes[0].terminal.scroll_lines(0.5));
        assert_eq!(replay.panes[0].screen().contents(), "one\ntwo");
        assert_eq!(replay.panes[1].screen().contents(), "two\nthree");
        assert!(replay.advance());
        assert_eq!(replay.panes[0].screen().contents(), "one\ntwo");
        assert!(replay.advance());
        assert!(replay.panes[0].screen().alternate_screen());
        assert!(!replay.panes[0].terminal.scroll_lines(10.));
        assert!(replay.advance());
        assert!(replay.panes[0].terminal.scroll_lines(100.));
        assert_eq!(replay.panes[0].screen().contents(), "one\ntwo");
        assert!(replay.panes[0].terminal.scroll_lines(-100.));
        assert_eq!(replay.panes[0].screen().contents(), "three\nfour");
    }

    #[test]
    fn both_browser_editor_recordings_render_traditional_chinese_in_four_independent_panes() {
        let mut replay = Replay::load(DEMO, true).unwrap();
        assert_eq!(replay.panes.len(), 4);
        while replay.advance() {}
        for (pane, name) in replay.panes.iter().zip(["vim", "vi", "vim", "vi"]) {
            assert_eq!(pane.name(), name);
            assert!(pane.screen().contents().contains("繁體中文 Vim 畫面測試"));
        }
        replay.restart();
        assert!(
            replay
                .panes
                .iter()
                .all(|p| p.screen().contents().is_empty())
        );
        assert!(replay.advance());
    }

    #[test]
    fn replay_keeps_split_utf8_and_cursor_edits_between_chunks() {
        // The recording below puts a wide character across two chunks and overwrites the first column.
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let chunks = [&[0xe4_u8][..], &[0xb8, 0xad, b'a'][..], b"\rX".as_slice()];
        let text = serde_json::json!({"captures":[{"editor":"test","cols":8,"rows":2,"chunks":chunks.map(|c| STANDARD.encode(c))}]}).to_string();
        let mut replay = Replay::load(&text, false).unwrap();
        assert!(replay.advance());
        assert!(replay.advance());
        let screen = replay.panes[0].screen();
        assert_eq!(screen.cell(0, 0).unwrap().contents(), "中");
        assert!(screen.cell(0, 1).unwrap().is_wide_continuation());
        assert!(replay.advance());
        assert_eq!(replay.panes[0].screen().cell(0, 0).unwrap().contents(), "X");
    }

    #[test]
    fn rejects_empty_layouts_corrupt_bytes_and_oversized_grids() {
        for text in [
            r#"{"captures":[]}"#,
            r#"{"captures":[{"editor":"test","cols":8,"rows":2,"chunks":["!!"]}]}"#,
            r#"{"captures":[{"editor":"test","cols":65535,"rows":65535,"chunks":[]}]}"#,
        ] {
            assert!(Replay::load(text, false).is_err());
        }
    }
}
