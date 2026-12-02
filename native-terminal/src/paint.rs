use gpui::{
    App, Bounds, FontStyle, FontWeight, Hsla, Pixels, TextRun, UnderlineStyle, Window, fill, font,
    point, px, rgb, size,
};
use lunport_terminal_replay::CellPosition;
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

pub const BACKGROUND: u32 = 0x101318;

const DARK_ANSI: [u32; 16] = [
    0x323742, 0xe06c75, 0x98c379, 0xe5c07b, 0x61afef, 0xc678dd, 0x56b6c2, 0xabb2bf, 0x5c6370,
    0xf28b94, 0xb3d796, 0xf5d79b, 0x8bc6f7, 0xdda0f1, 0x83d0d8, 0xf8fafc,
];

const LIGHT_ANSI: [u32; 16] = [
    0x24292f, 0xb42332, 0x246b35, 0x806000, 0x1458b0, 0x8249a5, 0x146c73, 0x57606a, 0x6e7781,
    0xcf2438, 0x2d7c40, 0x936b00, 0x2671ce, 0x9c55be, 0x1c7d86, 0x8c959f,
];

#[derive(Clone, Copy)]
pub struct TerminalStyle {
    pub font_size: f32,
    pub background: u32,
    pub text: u32,
    selection: u32,
    ansi: &'static [u32; 16],
}

impl TerminalStyle {
    pub fn new(font_size: f32, dark: bool) -> Self {
        if dark {
            Self {
                font_size,
                background: BACKGROUND,
                text: 0xdee3ea,
                selection: 0x385577,
                ansi: &DARK_ANSI,
            }
        } else {
            Self {
                font_size,
                background: 0xf6f7f9,
                text: 0x20242b,
                selection: 0xbdd4fc,
                ansi: &LIGHT_ANSI,
            }
        }
    }
}

fn color(value: Color, default: u32, palette: &[u32; 16]) -> u32 {
    match value {
        Color::Default => default,
        Color::Rgb(r, g, b) => u32::from_be_bytes([0, r, g, b]),
        Color::Idx(n @ 0..=15) => palette[usize::from(n)],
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
        let cursor = if screen.hide_cursor() || screen.scrollback() > 0 {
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
                    std::mem::swap(&mut fg, &mut bg);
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
                .all(|s| s.style.fg == DARK_ANSI[1] && s.style.bg == DARK_ANSI[4] && s.style.bold)
        );
    }
}
