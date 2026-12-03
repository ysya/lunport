//! The native interface's shared look: the web interface's icons, colours and measures, and the building blocks its windows are
//! laid out with. Lengths are in rems so that they follow the chosen interface text size, as the web interface's do.
// The library window's building blocks have no user in a build without the owned core.
#![cfg_attr(not(feature = "owned-core"), allow(dead_code))]
mod icons;

use gpui::{App, Div, FontWeight, Hsla, SharedString, Stateful, div, prelude::*, px, rems};
use gpui_component::{ActiveTheme, Icon};
use std::borrow::Cow;

/// The width of the navigation column, and of the rail it collapses to.
pub(crate) const NAVIGATION_WIDTH: f32 = 13.875;
pub(crate) const NAVIGATION_RAIL: f32 = if cfg!(target_os = "macos") { 5.25 } else { 3.75 };
/// The width of the column that narrows a page.
pub(crate) const COLLECTIONS_WIDTH: f32 = 14.25;
/// The height of a window's top bar, and the least height of its status bar.
pub(crate) const BAR_HEIGHT: f32 = 3.2;
pub(crate) const STATUS_HEIGHT: f32 = 2.;
/// The space between a page's edge and its content.
pub(crate) const PAGE_INSET: f32 = 1.6;

/// The weights the web interface uses between medium and bold.
pub(crate) const WEIGHT_550: FontWeight = FontWeight(550.);
pub(crate) const WEIGHT_650: FontWeight = FontWeight(650.);

/// The icons compiled into the binary, served to the interface by their path.
pub(crate) struct Assets;

impl gpui::AssetSource for Assets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        Ok(icons::ICONS
            .iter()
            .find(|(name, _)| *name == path)
            .map(|(_, bytes)| Cow::Borrowed(*bytes)))
    }

    fn list(&self, path: &str) -> gpui::Result<Vec<SharedString>> {
        Ok(icons::ICONS
            .iter()
            .filter(|(name, _)| name.starts_with(path))
            .map(|(name, _)| SharedString::from(*name))
            .collect())
    }
}

/// One of the compiled icons, by its file name without the extension, one rem square.
pub(crate) fn icon(name: &str) -> Icon {
    Icon::default().path(SharedString::from(format!("icons/{name}.svg")))
}

/// `share` of `top` over `base`, as CSS `color-mix` blends two colours.
pub(crate) fn mix(top: Hsla, base: Hsla, share: f32) -> Hsla {
    let (top, base) = (gpui::Rgba::from(top), gpui::Rgba::from(base));
    let blend = |a: f32, b: f32| a * share + b * (1. - share);
    gpui::Rgba {
        r: blend(top.r, base.r),
        g: blend(top.g, base.g),
        b: blend(top.b, base.b),
        a: blend(top.a, base.a),
    }
    .into()
}

/// The ground of the chosen row or card: a tenth of the primary colour over the background.
pub(crate) fn selected(cx: &App) -> Hsla {
    mix(cx.theme().primary, cx.theme().background, 0.10)
}

/// The small heading above a group of navigation items.
pub(crate) fn navigation_heading(label: &'static str, cx: &App) -> Div {
    div()
        .min_h(rems(1.5))
        .px(rems(0.65))
        .py(rems(0.1))
        .flex()
        .items_center()
        .text_size(rems(0.75))
        .font_weight(WEIGHT_650)
        .text_color(cx.theme().muted_foreground)
        .child(label)
}

/// A row of the navigation column: an icon, a label and a count. The chosen one takes the primary colour on its tinted ground.
/// A collapsed column shows the icon alone.
pub(crate) fn navigation_item(
    id: impl Into<gpui::ElementId>,
    icon_name: &str,
    label: &'static str,
    count: Option<usize>,
    chosen: bool,
    collapsed: bool,
    cx: &App,
) -> Stateful<Div> {
    let theme = cx.theme();
    let hover = theme.accent;
    let foreground = if chosen { theme.primary } else { theme.foreground };
    div()
        .id(id)
        .min_h(rems(2.25))
        .px(rems(0.65))
        .py(rems(0.5))
        .flex()
        .items_center()
        .gap(rems(0.65))
        .rounded(rems(0.45))
        .cursor_pointer()
        .text_size(rems(0.85))
        .text_color(foreground)
        .when(collapsed, |row| row.justify_center())
        .when(chosen, |row| row.bg(selected(cx)).font_weight(FontWeight::SEMIBOLD))
        .when(!chosen, |row| row.hover(move |row| row.bg(hover)))
        .child(icon(icon_name).text_color(foreground))
        .when(!collapsed, |row| {
            row.child(div().flex_1().min_w_0().truncate().child(label))
                .children(count.map(|count| {
                    div()
                        .min_w(rems(1.3))
                        .flex()
                        .justify_end()
                        .text_size(rems(0.75))
                        .child(count.to_string())
                }))
        })
}

/// A row of the column that narrows a page: an icon, a name and a count.
pub(crate) fn collection_item(
    id: impl Into<gpui::ElementId>,
    icon_name: &str,
    label: impl Into<SharedString>,
    count: usize,
    chosen: bool,
    cx: &App,
) -> Stateful<Div> {
    let theme = cx.theme();
    let (hover, muted) = (theme.accent, theme.muted_foreground);
    let foreground = if chosen { theme.primary } else { theme.foreground };
    div()
        .id(id)
        .px(rems(0.55))
        .py(rems(0.45))
        .flex()
        .items_center()
        .gap(rems(0.55))
        .rounded(rems(0.4))
        .cursor_pointer()
        .text_size(rems(0.8))
        .text_color(foreground)
        .when(chosen, |row| row.bg(selected(cx)))
        .when(!chosen, |row| row.hover(move |row| row.bg(hover)))
        .child(icon(icon_name).text_color(foreground))
        .child(div().flex_1().min_w_0().truncate().child(label.into()))
        .child(
            div()
                .text_size(rems(0.7))
                .text_color(if chosen { foreground } else { muted })
                .child(count.to_string()),
        )
}

/// The number of records beside a page's title.
pub(crate) fn total(count: usize, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .min_w(rems(1.5))
        .h(rems(1.4))
        .px(rems(0.35))
        .flex()
        .items_center()
        .justify_center()
        .border_1()
        .border_color(theme.border)
        .rounded(rems(0.4))
        .bg(theme.background)
        .text_size(rems(0.8))
        .font_weight(FontWeight::MEDIUM)
        .text_color(theme.muted_foreground)
        .child(count.to_string())
}

/// A page's title with the number of records it lists.
pub(crate) fn page_title(title: impl Into<SharedString>, count: Option<usize>, cx: &App) -> Div {
    div()
        .flex()
        .items_center()
        .gap(rems(0.6))
        .min_w_0()
        .child(
            div()
                .truncate()
                .text_size(px(20.))
                .line_height(px(28.))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
        .children(count.map(|count| total(count, cx)))
}

/// A tag, as the cards and the details show it.
pub(crate) fn tag(label: impl Into<SharedString>, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .max_w(rems(8.))
        .truncate()
        .px(rems(0.35))
        .py(rems(0.12))
        .rounded(rems(0.25))
        .bg(theme.muted)
        .text_size(rems(0.7))
        .text_color(theme.muted_foreground)
        .child(label.into())
}

/// What a page shows when it has nothing to list.
pub(crate) fn empty_state(icon_name: &str, title: &'static str, hint: &'static str, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .min_h(rems(17.))
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(rems(0.9))
        .child(
            div()
                .size(rems(3.5))
                .flex()
                .items_center()
                .justify_center()
                .border_1()
                .border_color(theme.border)
                .rounded(rems(1.))
                .bg(theme.background)
                .child(icon(icon_name).size(rems(1.4)).text_color(theme.muted_foreground)),
        )
        .child(div().font_weight(FontWeight::SEMIBOLD).child(title))
        .child(
            div()
                .max_w(rems(20.))
                .text_size(rems(0.85))
                .text_color(theme.muted_foreground)
                .child(hint),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::AssetSource;

    #[test]
    fn every_compiled_icon_is_a_drawing_and_an_unknown_one_is_absent() {
        assert!(!icons::ICONS.is_empty());
        for (name, bytes) in icons::ICONS {
            assert!(name.starts_with("icons/") && name.ends_with(".svg"), "{name}");
            assert!(bytes.starts_with(b"<svg "), "{name}");
        }
        // The component library draws its own controls with these.
        for needed in ["check", "chevron-down", "close", "search", "loader", "circle-x"] {
            assert!(Assets.load(&format!("icons/{needed}.svg")).unwrap().is_some(), "{needed}");
        }
        assert!(Assets.load("icons/absent.svg").unwrap().is_none());
        assert_eq!(Assets.list("icons/").unwrap().len(), icons::ICONS.len());
    }

    #[test]
    fn colours_mix_by_share_as_the_web_interface_mixes_them() {
        let (white, black) = (gpui::white(), gpui::black());
        let tenth = gpui::Rgba::from(mix(white, black, 0.10));
        assert!((tenth.r - 0.1).abs() < 0.01 && (tenth.a - 1.).abs() < 0.01);
        let faded = gpui::Rgba::from(mix(white, gpui::transparent_black(), 0.65));
        assert!((faded.a - 0.65).abs() < 0.01);
    }
}
