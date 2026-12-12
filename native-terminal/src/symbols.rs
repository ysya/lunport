//! The prompt symbols a terminal draws itself: Powerline separators and Nerd Font icons.
//!
//! The text font has none of them, and GPUI skips a font that has no `m`, which is the case for the bundled symbols
//! font. So a symbol is drawn from its outline in that font instead of being shaped as text.
use gpui::{Bounds, FillOptions, Path, PathBuilder, PathStyle, Pixels, SharedString, point, px};
use std::{borrow::Cow, fmt::Write as _, ops::Range, sync::LazyLock};
use ttf_parser::{Face, OutlineBuilder, Rect};

/// Symbols Nerd Font Mono, as its project publishes it. Every glyph is drawn in a square of one em.
static FONT: LazyLock<Face<'static>> = LazyLock::new(|| {
    const FILE: &[u8] = include_bytes!("../../src/assets/fonts/SymbolsNerdFontMono-Regular.ttf");
    Face::parse(FILE, 0).expect("the bundled symbols font")
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Symbol {
    /// Meets the coloured cells on either side of it, so it is stretched to fill its own cell.
    Separator(char),
    /// Keeps its proportions, and may reach into a blank cell after it.
    Icon(char),
}

impl Symbol {
    /// The symbol a cell with this text shows. Text the bundled font cannot draw is left to the text font.
    pub fn of(text: &str) -> Option<Self> {
        let mut chars = text.chars();
        let symbol = match (chars.next()?, chars.next()) {
            (c @ '\u{e0b0}'..='\u{e0d7}', None) => Self::Separator(c),
            (
                c @ ('\u{e000}'..='\u{f8ff}'
                | '\u{f0000}'..='\u{ffffd}'
                | '\u{23fb}'..='\u{23fe}'
                | '\u{2b58}'),
                None,
            ) => Self::Icon(c),
            _ => return None,
        };
        let (Self::Separator(c) | Self::Icon(c)) = symbol;
        FONT.glyph_index(c).map(|_| symbol)
    }
}

/// A step of an outline. Across, 0 and 1 are the sides of the em square; down, they are its top and bottom.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Move([f32; 2]),
    Line([f32; 2]),
    Quad([f32; 2], [f32; 2]),
    Cubic([f32; 2], [f32; 2], [f32; 2]),
    Close,
}

impl Step {
    fn map(self, at: impl Fn([f32; 2]) -> [f32; 2]) -> Self {
        match self {
            Self::Move(to) => Self::Move(at(to)),
            Self::Line(to) => Self::Line(at(to)),
            Self::Quad(control, to) => Self::Quad(at(control), at(to)),
            Self::Cubic(first, second, to) => Self::Cubic(at(first), at(second), at(to)),
            Self::Close => Self::Close,
        }
    }
}

#[derive(Default)]
struct Outline(Vec<Step>);

impl Outline {
    fn at(x: f32, y: f32) -> [f32; 2] {
        let em = f32::from(FONT.units_per_em());
        [x / em, (f32::from(FONT.ascender()) - y) / em]
    }
}

impl OutlineBuilder for Outline {
    fn move_to(&mut self, x: f32, y: f32) {
        self.0.push(Step::Move(Self::at(x, y)));
    }
    fn line_to(&mut self, x: f32, y: f32) {
        self.0.push(Step::Line(Self::at(x, y)));
    }
    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        self.0.push(Step::Quad(Self::at(x1, y1), Self::at(x, y)));
    }
    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        self.0.push(Step::Cubic(Self::at(x1, y1), Self::at(x2, y2), Self::at(x, y)));
    }
    fn close(&mut self) {
        self.0.push(Step::Close);
    }
}

fn outline(symbol: char) -> Option<(Vec<Step>, Rect)> {
    let mut outline = Outline::default();
    let bounds = FONT.outline_glyph(FONT.glyph_index(symbol)?, &mut outline)?;
    Some((outline.0, bounds))
}

/// Serves the drawings of the icons by the path that `asset` names them with.
pub struct Assets;

impl gpui::AssetSource for Assets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        Ok(svg(path).map(Cow::Owned))
    }

    fn list(&self, _path: &str) -> gpui::Result<Vec<SharedString>> {
        Ok(Vec::new())
    }
}

pub fn asset(icon: char) -> String {
    format!("symbols/{:x}.svg", u32::from(icon))
}

/// The em square of the icon at `path`, or nothing when the path names no icon of the font.
pub fn svg(path: &str) -> Option<Vec<u8>> {
    let code = path.strip_prefix("symbols/")?.strip_suffix(".svg")?;
    let (steps, _) = outline(char::from_u32(u32::from_str_radix(code, 16).ok()?)?)?;
    let mut drawing = String::from(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><path d=""#);
    for step in steps {
        let _ = match step {
            Step::Move([x, y]) => write!(drawing, "M{x} {y}"),
            Step::Line([x, y]) => write!(drawing, "L{x} {y}"),
            Step::Quad([x1, y1], [x, y]) => write!(drawing, "Q{x1} {y1} {x} {y}"),
            Step::Cubic([x1, y1], [x2, y2], [x, y]) => write!(drawing, "C{x1} {y1} {x2} {y2} {x} {y}"),
            Step::Close => write!(drawing, "Z"),
        };
    }
    drawing.push_str(r#""/></svg>"#);
    Some(drawing.into_bytes())
}

/// Where an icon's ink starts and ends across its em square.
pub fn icon_extent(icon: char) -> Range<f32> {
    let em = f32::from(FONT.units_per_em());
    FONT.glyph_index(icon)
        .and_then(|glyph| FONT.glyph_bounding_box(glyph))
        .map_or(0. ..1., |ink| f32::from(ink.x_min) / em..f32::from(ink.x_max) / em)
}

/// The offset of an icon's em square from the corner of its cell, and its side. An icon is as large as the text, or as
/// its `cells` allow. It sits in the middle of its first cell, as a letter does, unless it is wider than that.
pub fn place_icon(extent: Range<f32>, advance: f32, cells: u16, font_size: f32, row_height: f32) -> (f32, f32, f32) {
    let side = font_size.min(advance * f32::from(cells));
    let ink = (extent.end - extent.start) * side;
    let left = ((advance - ink) / 2.).max(0.);
    (left - extent.start * side, (row_height - side) / 2., side)
}

/// A separator's outline, stretched to a cell of this size. What it draws beyond its own advance, to overlap its
/// neighbours, stays outside the cell.
fn separator_steps(separator: char, width: f32, height: f32) -> Vec<Step> {
    let Some((steps, ink)) = outline(separator) else {
        return Vec::new();
    };
    let em = f32::from(FONT.units_per_em());
    let (start, end) = (f32::from(ink.x_min).max(0.) / em, f32::from(ink.x_max).min(em) / em);
    let cell = |[x, y]: [f32; 2]| [(x - start) / (end - start) * width, y * height];
    steps.into_iter().map(|step| step.map(cell)).collect()
}

/// A separator filling `cell`. The caller clips it to the cell.
pub fn separator(separator: char, cell: Bounds<Pixels>) -> Option<Path<Pixels>> {
    let steps = separator_steps(separator, cell.size.width.into(), cell.size.height.into());
    if steps.is_empty() {
        return None;
    }
    let at = |[x, y]: [f32; 2]| cell.origin + point(px(x), px(y));
    let mut path = PathBuilder::fill().with_style(PathStyle::Fill(FillOptions::non_zero()));
    for step in steps {
        match step {
            Step::Move(to) => path.move_to(at(to)),
            Step::Line(to) => path.line_to(at(to)),
            Step::Quad(control, to) => path.curve_to(at(to), at(control)),
            Step::Cubic(first, second, to) => path.cubic_bezier_to(at(to), at(first), at(second)),
            Step::Close => path.close(),
        }
    }
    path.build().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    const BRANCH: char = '\u{e0a0}';

    #[test]
    fn only_a_lone_symbol_of_the_bundled_font_is_drawn() {
        for separator in ['\u{e0b0}', '\u{e0b2}', '\u{e0bf}', '\u{e0c0}', '\u{e0d7}'] {
            assert_eq!(Symbol::of(&separator.to_string()), Some(Symbol::Separator(separator)), "{separator:?}");
        }
        for icon in [BRANCH, '\u{e725}', '\u{f07b}', '\u{f8ff}', '\u{f0001}', '\u{23fb}', '\u{2b58}'] {
            let expected = (icon != '\u{f8ff}').then_some(Symbol::Icon(icon));
            assert_eq!(Symbol::of(&icon.to_string()), expected, "{icon:?}");
        }
        for text in ["", " ", "A", "─", "中", "❯", "\u{e0c9}", "\u{e0a0}\u{301}", "AB"] {
            assert_eq!(Symbol::of(text), None, "{text:?}");
        }
    }

    #[test]
    fn an_icon_keeps_its_proportions_inside_the_cells_it_may_use() {
        for icon in [BRANCH, '\u{f07b}', '\u{f09b}'] {
            let extent = icon_extent(icon);
            assert!(extent.start >= 0. && extent.end <= 1.001 && extent.end - extent.start > 0.3, "{icon:?} {extent:?}");
            for font_size in [10., 14., 24.] {
                let (advance, row) = (font_size * 0.602, font_size * 1.35);
                for cells in [1, 2] {
                    let (x, y, side) = place_icon(extent.clone(), advance, cells, font_size, row);
                    let (left, right) = (x + extent.start * side, x + extent.end * side);
                    assert!(left >= -0.01 && right <= advance * f32::from(cells) + 0.01, "{icon:?} {cells} {left} {right}");
                    assert!(y >= 0. && (2. * y + side - row).abs() < 0.01, "centred in the row");
                    assert_eq!(side, font_size.min(advance * f32::from(cells)));
                }
            }
        }
        // A narrow icon sits in the middle of its own cell, as a letter does, and leaves the blank cell blank.
        let extent = icon_extent(BRANCH);
        let (x, _, side) = place_icon(extent.clone(), 8.4, 2, 14., 18.9);
        assert!((x + (extent.start + extent.end) / 2. * side - 4.2).abs() < 0.01);
    }

    #[test]
    fn a_separator_fills_its_cell_from_edge_to_edge() {
        let corners = |separator| {
            let points: Vec<[f32; 2]> = separator_steps(separator, 10., 20.)
                .iter()
                .filter_map(|step| match *step {
                    Step::Move(to) | Step::Line(to) | Step::Quad(_, to) | Step::Cubic(_, _, to) => Some(to),
                    Step::Close => None,
                })
                .collect();
            assert!(!points.is_empty(), "{separator:?}");
            points
        };
        // The base reaches over the top and bottom of the cell, and the tip touches the far side at half height.
        for (separator, base, tip) in [('\u{e0b0}', 0., 10.), ('\u{e0b2}', 10., 0.)] {
            let points = corners(separator);
            let on_base = |[x, _]: &[f32; 2]| if base == 0. { *x <= 0.01 } else { *x >= 9.99 };
            assert!(points.iter().any(|point| on_base(point) && point[1] <= 0.), "{points:?}");
            assert!(points.iter().any(|point| on_base(point) && point[1] >= 20.), "{points:?}");
            assert!(points.iter().any(|[x, y]| (x - tip).abs() < 0.01 && (y - 10.).abs() < 0.5), "{points:?}");
        }
        let cell = Bounds::new(gpui::point(gpui::px(3.), gpui::px(5.)), gpui::size(gpui::px(10.), gpui::px(20.)));
        for separator in ('\u{e0b0}'..='\u{e0d7}').filter(|c| Symbol::of(&c.to_string()).is_some()) {
            assert!(self::separator(separator, cell).is_some(), "{separator:?}");
        }
        assert!(self::separator('A', cell).is_none());
    }

    #[test]
    fn an_icon_is_served_as_a_drawing_of_its_outline() {
        assert_eq!(asset(BRANCH), "symbols/e0a0.svg");
        let drawing = String::from_utf8(svg(&asset(BRANCH)).unwrap()).unwrap();
        let outline = drawing
            .strip_prefix(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><path d="M"#)
            .and_then(|rest| rest.strip_suffix(r#"Z"/></svg>"#))
            .unwrap_or_else(|| panic!("{drawing}"));
        let numbers: Vec<f32> = outline
            .split(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '-')))
            .filter(|number| !number.is_empty())
            .map(|number| number.parse().unwrap())
            .collect();
        assert!(numbers.len() > 20 && numbers.iter().all(|number| (-0.001..=1.001).contains(number)), "{drawing}");
        for absent in ["symbols/41.svg", "symbols/e0c9.svg", "symbols/zz.svg", "icons/e0a0.svg", ""] {
            assert!(svg(absent).is_none(), "{absent}");
        }
    }
}
