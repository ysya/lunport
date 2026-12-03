//! The native interface's shared look: the web interface's icons, and the building blocks its windows are laid out with, in the
//! colours of the chosen theme.
mod icons;

use gpui::{App, Div, Hsla, SharedString, Stateful, div, prelude::*, px};
use gpui_component::{ActiveTheme, Icon, Sizable};
use std::borrow::Cow;

/// The widths of the library window's columns.
pub(crate) const NAVIGATION_WIDTH: f32 = 176.;
pub(crate) const BROWSE_WIDTH: f32 = 208.;
/// The height of a window's top bar and status bar.
pub(crate) const BAR_HEIGHT: f32 = 44.;
pub(crate) const STATUS_HEIGHT: f32 = 28.;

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

/// One of the compiled icons, by its file name without the extension.
pub(crate) fn icon(name: &str) -> Icon {
    Icon::default()
        .path(SharedString::from(format!("icons/{name}.svg")))
        .small()
}

/// The small heading above a group of navigation items.
pub(crate) fn section_label(label: &'static str, cx: &App) -> Div {
    div()
        .px_2()
        .pt_3()
        .pb_1()
        .text_xs()
        .text_color(cx.theme().muted_foreground)
        .child(label)
}

/// A row of a navigation column: an icon, a label and a count. The chosen one is filled and takes the primary colour.
pub(crate) fn navigation_item(
    id: impl Into<gpui::ElementId>,
    icon_name: &str,
    label: impl Into<SharedString>,
    count: Option<usize>,
    chosen: bool,
    cx: &App,
) -> Stateful<Div> {
    let theme = cx.theme();
    let (hover, foreground) = (theme.sidebar_accent, if chosen { theme.primary } else { theme.foreground });
    div()
        .id(id)
        .h(px(30.))
        .px_2()
        .flex()
        .items_center()
        .gap_2()
        .rounded_md()
        .cursor_pointer()
        .text_sm()
        .text_color(foreground)
        .when(chosen, |row| row.bg(theme.sidebar_accent).font_weight(gpui::FontWeight::MEDIUM))
        .hover(move |row| row.bg(hover))
        .child(icon(icon_name).text_color(foreground))
        .child(div().flex_1().min_w_0().truncate().child(label.into()))
        .children(count.map(|count| {
            div()
                .text_xs()
                .text_color(if chosen { foreground } else { theme.muted_foreground })
                .child(count.to_string())
        }))
}

/// A bordered surface for one record in a list of them.
pub(crate) fn card(id: impl Into<gpui::ElementId>, chosen: bool, cx: &App) -> Stateful<Div> {
    let theme = cx.theme();
    let hover = theme.accent;
    div()
        .id(id)
        .p_3()
        .rounded_lg()
        .border_1()
        .border_color(if chosen { theme.primary } else { theme.border })
        .bg(theme.group_box)
        .hover(move |card| card.bg(hover))
}

/// A page's title with the number of records it lists.
pub(crate) fn page_title(title: impl Into<SharedString>, count: Option<usize>, cx: &App) -> Div {
    div()
        .flex()
        .items_baseline()
        .gap_2()
        .child(
            div()
                .text_xl()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .child(title.into()),
        )
        .children(count.map(|count| {
            div()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(count.to_string())
        }))
}

/// A short label on a tinted ground, for a tag or a state.
pub(crate) fn pill(label: impl Into<SharedString>, colour: Hsla, cx: &App) -> Div {
    div()
        .px_1p5()
        .rounded_sm()
        .border_1()
        .border_color(cx.theme().border)
        .text_xs()
        .text_color(colour)
        .child(label.into())
}

/// A line of secondary text under a record's name.
pub(crate) fn detail(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .text_xs()
        .truncate()
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// What a list shows when it has nothing to list.
pub(crate) fn empty_state(icon_name: &str, title: &'static str, hint: &'static str, cx: &App) -> Div {
    let muted = cx.theme().muted_foreground;
    div()
        .flex_1()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_2()
        .py_8()
        .child(icon(icon_name).large().text_color(muted))
        .child(div().font_weight(gpui::FontWeight::MEDIUM).child(title))
        .child(div().text_sm().text_color(muted).child(hint))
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
}
