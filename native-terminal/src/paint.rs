use gpui::{
    App, Bounds, FontStyle, FontWeight, Hsla, Pixels, TextRun, UnderlineStyle, Window, fill, font,
    point, px, rgb, size,
};
use lunport_terminal_replay::{
    CellPosition,
    colors::{Color as RgbColor, Preset, preset},
};
use vt100::{Color, Screen};

#[derive(Clone, Copy)]
pub struct GridBounds {
    bounds: Bounds<Pixels>,
    advance: f32,
    pub row_height: Pixels,
    rows: u16,
    cols: u16,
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
        let cursor = if !style.cursor_visible || screen.hide_cursor() || screen.scrollback() > 0 {
            None
        } else {
            Some(screen.cursor_position())
        };
        for row in 0..rows.get() {
            for col in 0..cols.get() {
                let cell = screen.cell(row, col).expect("inside the screen");
                if cell.is_wide_continuation() {
                    continue;
                }
                let mut fg = color(cell.fgcolor(), style.text, style.ansi);
                let mut bg = color(cell.bgcolor(), style.background, style.ansi);
                if cell.inverse() {
                    std::mem::swap(&mut fg, &mut bg);
                }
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
                    width: if cell.is_wide() { 2 } else { 1 },
                    text: text.into(),
                    style,
                    ascii,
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
        };
        for span in self.spans {
            let origin = geometry.cursor_bounds((span.row, span.col)).origin;
            if span.style.bg != self.style.background {
                window.paint_quad(fill(
                    Bounds::new(
                        origin,
                        size(px(advance * f32::from(span.width)), line_height),
                    ),
                    rgb(span.style.bg),
                ));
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
}
