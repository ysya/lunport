use gpui::{
    App, Bounds, ContentMask, FontStyle, FontWeight, Hsla, Pixels, TextRun, TransformationMatrix,
    UnderlineStyle, Window, fill, font, point, px, rgb, size,
};
use lunport_terminal_replay::{
    CellPosition,
    colors::{Color as RgbColor, Preset, preset},
    symbols::{self, Symbol},
};
use vt100::{Color, Screen};

#[derive(Clone, Copy)]
pub struct GridBounds {
    bounds: Bounds<Pixels>,
    advance: f32,
    pub row_height: Pixels,
    rows: u16,
    cols: u16,
    /// Device pixels in a point.
    scale: f32,
}

impl GridBounds {
    pub fn cell_boundary(self, point: gpui::Point<Pixels>) -> CellPosition {
        let point = point - self.bounds.origin;
        let row = (f32::from(point.y) / f32::from(self.row_height)).floor() as u16;
        let col = (f32::from(point.x) / self.advance).round() as u16;
        (row.min(self.rows - 1), col.min(self.cols))
    }
}

pub fn terminal_font() -> gpui::Font {
    let family = if cfg!(target_os = "macos") {
        "Menlo"
    } else if cfg!(windows) {
        "Consolas"
    } else {
        "DejaVu Sans Mono"
    };
    font(family)
}

pub fn cell_advance(window: &Window, font_size: f32) -> f32 {
    let normal = terminal_font();
    let font_id = window.text_system().resolve_font(&normal);
    f32::from(
        window
            .text_system()
            .ch_advance(font_id, px(font_size))
            .unwrap_or(px(font_size * 0.6)),
    )
}

impl GridBounds {
    pub fn cursor_bounds(self, (row, col): CellPosition) -> Bounds<Pixels> {
        Bounds::new(
            self.bounds.origin
                + point(
                    px(self.advance * f32::from(col.min(self.cols - 1))),
                    self.row_height * f32::from(row),
                ),
            size(px(self.advance), self.row_height),
        )
    }

    /// `count` cells from this one on, to be filled with colour. Their edges are on whole device pixels, where the neighbours' are
    /// too, so that nothing shows between two of them.
    fn cells(self, (row, col): CellPosition, count: u16) -> Bounds<Pixels> {
        let edge = |start: Pixels, length: f32| {
            px(((f32::from(start) + length) * self.scale).round() / self.scale)
        };
        let across = |col: u16| edge(self.bounds.left(), self.advance * f32::from(col));
        let down = |row: u16| edge(self.bounds.top(), f32::from(self.row_height) * f32::from(row));
        Bounds::from_corners(
            point(across(col), down(row)),
            point(across(col + count), down(row + 1)),
        )
    }
}

#[derive(Clone, Copy)]
pub struct TerminalStyle {
    pub font_size: f32,
    pub background: u32,
    pub text: u32,
    selection: u32,
    cursor: u32,
    pub cursor_visible: bool,
    ansi: &'static [RgbColor; 16],
}

impl TerminalStyle {
    pub fn new(font_size: f32, dark: bool) -> Self {
        Self::from_preset(font_size, dark, preset(None))
    }

    pub fn from_preset(font_size: f32, dark: bool, preset: &'static Preset) -> Self {
        let colors = preset.surfaces.get(dark);
        Self {
            font_size,
            background: colors.background.0,
            text: colors.foreground.0,
            selection: colors.sidebar_accent.0,
            cursor: colors.primary.0,
            cursor_visible: true,
            ansi: preset.ansi.get(dark),
        }
    }
}

fn color(value: Color, default: u32, palette: &[RgbColor; 16]) -> u32 {
    match value {
        Color::Default => default,
        Color::Rgb(r, g, b) => u32::from_be_bytes([0, r, g, b]),
        Color::Idx(n @ 0..=15) => palette[usize::from(n)].0,
        Color::Idx(n @ 16..=231) => {
            let n = n - 16;
            let levels = [0, 95, 135, 175, 215, 255];
            u32::from_be_bytes([
                0,
                levels[usize::from(n / 36)],
                levels[usize::from(n / 6 % 6)],
                levels[usize::from(n % 6)],
            ])
        }
        Color::Idx(n) => u32::from(n - 232) * 0x0a0a0a + 0x080808,
    }
}

#[derive(PartialEq)]
struct Style {
    fg: u32,
    bg: u32,
    bold: bool,
    italic: bool,
    underline: bool,
}

struct Span {
    row: u16,
    col: u16,
    width: u16,
    text: String,
    style: Style,
    ascii: bool,
    symbol: Option<Symbol>,
    /// How many cells the symbol may use, and the colour of the part of it that reaches past its own cell.
    cells: u16,
    spill: u32,
}

pub struct Grid {
    rows: u16,
    cols: u16,
    spans: Vec<Span>,
    style: TerminalStyle,
}

impl Grid {
    pub fn from_screen(
        screen: &Screen,
        selection: Option<std::ops::Range<CellPosition>>,
        style: TerminalStyle,
    ) -> Self {
        let (rows, cols) = screen.size();
        let mut spans: Vec<Span> = Vec::new();
        let cursor_at = (!screen.hide_cursor() && screen.scrollback() == 0)
            .then(|| screen.cursor_position());
        let cursor = cursor_at.filter(|_| style.cursor_visible);
        // A cell's own colours, before the cursor and the selection.
        let colours = |cell: &vt100::Cell| {
            let fg = color(cell.fgcolor(), style.text, style.ansi);
            let bg = color(cell.bgcolor(), style.background, style.ansi);
            if cell.inverse() { (bg, fg) } else { (fg, bg) }
        };
        let is_icon = |col: u16, row: u16| {
            let cell = screen.cell(row, col);
            cell.is_some_and(|cell| matches!(Symbol::of(cell.contents()), Some(Symbol::Icon(_))))
        };
        for row in 0..rows.get() {
            for col in 0..cols.get() {
                let cell = screen.cell(row, col).expect("inside the screen");
                if cell.is_wide_continuation() {
                    continue;
                }
                let own = colours(cell);
                let (mut fg, mut bg) = own;
                if cursor == Some((row, col)) {
                    fg = style.background;
                    bg = style.cursor;
                }
                if selection
                    .as_ref()
                    .is_some_and(|range| range.contains(&(row, col)))
                {
                    fg = style.text;
                    bg = style.selection;
                }
                let text = cell.contents();
                if text.is_empty() && bg == style.background && !cell.underline() {
                    continue;
                }
                let text = if text.is_empty() { " " } else { text };
                let style = Style {
                    fg,
                    bg,
                    bold: cell.bold(),
                    italic: cell.italic(),
                    underline: cell.underline(),
                };
                let ascii = text.is_ascii() && !cell.is_wide();
                let width = if cell.is_wide() { 2 } else { 1 };
                let symbol = Symbol::of(text);
                // An icon may reach into a blank cell after it, unless that cell starts another coloured segment or is the
                // cursor's, whether or not a blink hides it just now. Icons in a row keep to one cell each, so that they line up.
                let reaches = matches!(symbol, Some(Symbol::Icon(_)))
                    && !(col > 0 && is_icon(col - 1, row))
                    && cursor_at != Some((row, col + 1))
                    && screen.cell(row, col + 1).is_some_and(|next| {
                        matches!(next.contents(), "" | " ") && colours(next).1 == own.1
                    });
                // A shaped fallback glyph may have a different advance. Start the next span at its terminal column.
                if let Some(last) = spans.last_mut()
                    && ascii
                    && last.ascii
                    && last.row == row
                    && last.col + last.width == col
                    && last.style == style
                {
                    last.text.push_str(text);
                    last.width += 1;
                    continue;
                }
                spans.push(Span {
                    row,
                    col,
                    width,
                    text: text.into(),
                    style,
                    ascii,
                    symbol,
                    cells: if reaches { 2 } else { width },
                    spill: own.0,
                });
            }
        }
        Self {
            rows: rows.get(),
            cols: cols.get(),
            spans,
            style,
        }
    }

    pub fn paint(
        self,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<GridBounds> {
        let normal = terminal_font();
        let unit = cell_advance(window, self.style.font_size) / self.style.font_size;
        let font_size = self
            .style
            .font_size
            .min(f32::from(bounds.size.width) / (f32::from(self.cols) * unit))
            .min(f32::from(bounds.size.height) / (f32::from(self.rows) * 1.35));
        if font_size <= 0. {
            return None;
        }
        let advance = font_size * unit;
        let line_height = px(font_size * 1.35);
        let geometry = GridBounds {
            bounds,
            advance,
            row_height: line_height,
            rows: self.rows,
            cols: self.cols,
            scale: window.scale_factor(),
        };
        // Every background comes first: a glyph wider than its cell would lose the part that the next one covers.
        for span in &self.spans {
            if span.style.bg != self.style.background {
                window.paint_quad(fill(
                    geometry.cells((span.row, span.col), span.width),
                    rgb(span.style.bg),
                ));
            }
        }
        for mut span in self.spans {
            let origin = geometry.cursor_bounds((span.row, span.col)).origin;
            if span.symbol.is_some() {
                paint_symbol(&span, geometry, font_size, window, cx);
                if !span.style.underline {
                    continue;
                }
                // The text font still draws the underline.
                span.text = " ".into();
            }
            let mut face = normal.clone();
            if span.style.bold {
                face.weight = FontWeight::BOLD;
            }
            if span.style.italic {
                face.style = FontStyle::Italic;
            }
            let color: Hsla = rgb(span.style.fg).into();
            let style = TextRun {
                len: span.text.len(),
                font: face,
                color,
                background_color: None,
                underline: span.style.underline.then_some(UnderlineStyle {
                    thickness: px(1.),
                    color: Some(color),
                    wavy: false,
                }),
                strikethrough: None,
            };
            let line =
                window
                    .text_system()
                    .shape_line(span.text.into(), px(font_size), &[style], None);
            line.paint(origin, line_height, window, cx)
                .expect("paint terminal glyphs");
        }
        Some(geometry)
    }
}

fn paint_symbol(
    span: &Span,
    geometry: GridBounds,
    font_size: f32,
    window: &mut Window,
    cx: &mut App,
) {
    let cell = geometry.cells((span.row, span.col), span.width);
    let (colour, spill): (Hsla, Hsla) = (rgb(span.style.fg).into(), rgb(span.spill).into());
    match span.symbol {
        Some(Symbol::Separator(separator)) => {
            if let Some(path) = symbols::separator(separator, cell) {
                window.with_content_mask(Some(ContentMask { bounds: cell }), |window| {
                    window.paint_path(path, colour);
                });
            }
        }
        Some(Symbol::Icon(icon)) => {
            let (x, y, side) = symbols::place_icon(
                symbols::icon_extent(icon),
                geometry.advance,
                span.cells,
                font_size,
                geometry.row_height.into(),
            );
            let em = Bounds::new(cell.origin + point(px(x), px(y)), size(px(side), px(side)));
            let mut paint = |bounds, colour| {
                window.with_content_mask(Some(ContentMask { bounds }), |window| {
                    let drawing = symbols::asset(icon).into();
                    // An icon that cannot be drawn leaves its cell blank.
                    let _ = window.paint_svg(em, drawing, TransformationMatrix::unit(), colour, cx);
                });
            };
            let room = geometry.cells((span.row, span.col), span.cells);
            if colour == spill || room.size.width <= cell.size.width {
                paint(room, colour);
            } else {
                // The cursor and the selection recolour its own cell, not the blank one it reaches into.
                paint(cell, colour);
                paint(Bounds::from_corners(point(cell.right(), cell.top()), room.bottom_right()), spill);
            }
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_theme_paints_ansi_and_the_cursor_without_changing_remote_cursor_state() {
        let mut parser = vt100::Parser::new(1.try_into().unwrap(), 6.try_into().unwrap(), 0);
        parser.process(b"\x1b[31mA");
        let mut style = TerminalStyle::from_preset(15., true, preset(Some("nord")));
        let grid = Grid::from_screen(parser.screen(), None, style);
        assert_eq!(grid.spans[0].style.fg, 0xbf616a);
        assert_eq!(grid.spans[1].style.bg, 0x88c0d0);
        assert_eq!(grid.style.background, 0x2e3440);
        style.cursor_visible = false;
        assert_eq!(
            Grid::from_screen(parser.screen(), None, style).spans.len(),
            1
        );
        assert!(!parser.screen().hide_cursor());
        parser.process(b"\x1b[?25l");
        style.cursor_visible = true;
        assert_eq!(
            Grid::from_screen(parser.screen(), None, style).spans.len(),
            1
        );
    }

    #[test]
    fn native_grid_places_text_after_wide_glyphs_and_honors_ansi_attributes() {
        let mut parser = vt100::Parser::default();
        parser.process("\x1b[?25l\x1b[31;44;1mAB中Z".as_bytes());
        let grid = Grid::from_screen(parser.screen(), None, TerminalStyle::new(14., true));
        let cells: Vec<_> = grid
            .spans
            .iter()
            .map(|s| (s.col, s.width, s.text.as_str()))
            .collect();
        assert_eq!(cells, [(0, 2, "AB"), (2, 2, "中"), (4, 1, "Z")]);
        assert!(
            grid.spans
                .iter()
                .all(|s| s.style.fg == preset(None).ansi.dark[1].0
                    && s.style.bg == preset(None).ansi.dark[4].0
                    && s.style.bold)
        );
    }

    /// The symbols of a one-row screen: column, cells and whether it is an icon.
    fn symbols_of(cols: u16, text: &str) -> Vec<(u16, u16, bool)> {
        let mut parser = vt100::Parser::new(1.try_into().unwrap(), cols.try_into().unwrap(), 0);
        parser.process(b"\x1b[?25l");
        parser.process(text.as_bytes());
        Grid::from_screen(parser.screen(), None, TerminalStyle::new(14., true))
            .spans
            .iter()
            .filter_map(|s| Some((s.col, s.cells, matches!(s.symbol?, Symbol::Icon(_)))))
            .collect()
    }

    #[test]
    fn an_icon_reaches_into_a_blank_cell_after_it_only() {
        // Before a letter it keeps to its own cell, and so does one at the end of the row.
        assert_eq!(symbols_of(8, "a\u{e0a0} main"), [(1, 2, true)]);
        assert_eq!(symbols_of(8, "a\u{e0a0}main"), [(1, 1, true)]);
        assert_eq!(symbols_of(2, "a\u{e0a0}"), [(1, 1, true)]);
        assert_eq!(symbols_of(8, "a\u{e0a0}"), [(1, 2, true)]);
        // Icons in a row line up, and a separator before an icon does not count.
        assert_eq!(symbols_of(8, "\u{f07b}\u{f07b} x"), [(0, 1, true), (1, 1, true)]);
        assert_eq!(symbols_of(8, "\u{e0b0}\u{f07b} x"), [(0, 1, false), (1, 2, true)]);
        // A blank of another colour belongs to the next segment.
        assert_eq!(symbols_of(8, "\x1b[44m\u{e0a0} \x1b[0m"), [(0, 2, true)]);
        assert_eq!(symbols_of(8, "\x1b[44m\u{e0a0}\x1b[0m x"), [(0, 1, true)]);
        assert_eq!(symbols_of(8, "plain ─ 中"), []);
    }

    #[test]
    fn the_cursor_and_the_selection_do_not_resize_an_icon_and_keep_all_of_it_visible() {
        let mut parser = vt100::Parser::new(1.try_into().unwrap(), 8.try_into().unwrap(), 0);
        parser.process("\x1b[31m\u{e0a0} m\r".as_bytes());
        let style = TerminalStyle::new(14., true);
        let red = style.ansi[1].0;
        let icon = |selection| {
            let grid = Grid::from_screen(parser.screen(), selection, style);
            let span = &grid.spans[0];
            assert!(span.symbol.is_some());
            (span.cells, span.style.fg, span.spill)
        };
        assert_eq!(icon(None), (2, style.background, red));
        assert_eq!(icon(Some((0, 0)..(0, 1))), (2, style.text, red));
    }

    #[test]
    fn an_icon_leaves_the_cell_after_it_to_the_cursor_even_while_that_blinks() {
        let mut parser = vt100::Parser::new(1.try_into().unwrap(), 8.try_into().unwrap(), 0);
        parser.process("\u{e0a0}".as_bytes());
        let mut style = TerminalStyle::new(14., true);
        let cells = |parser: &vt100::Parser, style| Grid::from_screen(parser.screen(), None, style).spans[0].cells;
        assert_eq!(cells(&parser, style), 1);
        style.cursor_visible = false;
        assert_eq!(cells(&parser, style), 1);
        parser.process(b"  ");
        assert_eq!(cells(&parser, style), 2);
    }

    #[test]
    fn neighbouring_cells_share_an_edge_on_a_whole_device_pixel() {
        let meet = |a: Pixels, b: Pixels| assert!(f32::from(a - b).abs() < 0.001, "{a} {b}");
        for (font_size, scale) in [(11., 2.), (14., 2.), (19., 2.), (13., 1.), (14., 1.25)] {
            let grid = GridBounds {
                bounds: Bounds::new(point(px(14.), px(100.)), size(px(1000.), px(600.))),
                advance: font_size * 0.602,
                row_height: px(font_size * 1.35),
                rows: 20,
                cols: 60,
                scale,
            };
            for at in 0..19 {
                let cell = grid.cells((at, at), 1);
                meet(cell.right(), grid.cells((at, at + 1), 2).left());
                meet(cell.bottom(), grid.cells((at + 1, at), 1).top());
                for side in [cell.left(), cell.right(), cell.top(), cell.bottom()] {
                    let device = f32::from(side) * scale;
                    assert!((device - device.round()).abs() < 0.001, "{font_size} {scale} {at}: {device}");
                }
            }
        }
    }
}
