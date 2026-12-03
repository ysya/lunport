//! The native interface's shared look: the web interface's icons, colours and measures, and the building blocks its windows are
//! laid out with. Lengths are in rems so that they follow the chosen interface text size, as the web interface's do.
// The library window's building blocks have no user in a build without the owned core.
#![cfg_attr(not(feature = "owned-core"), allow(dead_code))]
mod icons;
mod page;
pub(crate) use page::*;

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

/// The family that addresses, fingerprints and other exact text are set in.
pub(crate) fn mono(cx: &App) -> SharedString {
    cx.theme().mono_font_family.clone()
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

/// The width of the drawer an editor opens in, over the window's right edge.
pub(crate) const DRAWER_WIDTH: f32 = 32.;
/// The space between an editor's edge and its content.
pub(crate) const EDITOR_INSET: f32 = 1.5;

/// A form's input or select at the height and text size the web interface gives them.
pub(crate) fn field_size<E: gpui::Styled>(control: E) -> E {
    control.h(rems(2.4)).text_size(rems(0.85))
}

/// An editor's header: its symbol, its title over one line of what it edits, and the button that closes it.
pub(crate) fn editor_header(
    icon_name: &str,
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
    close: Option<gpui::AnyElement>,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    div()
        .flex_none()
        .flex()
        .items_center()
        .gap(rems(0.85))
        .pt(rems(1.35))
        .px(rems(EDITOR_INSET))
        .pb(rems(1.15))
        .child(
            div()
                .size(rems(2.65))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .border_1()
                .border_color(theme.border)
                .rounded(rems(0.65))
                .bg(theme.muted)
                .child(icon(icon_name).size(rems(1.25)).text_color(theme.muted_foreground)),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .truncate()
                        .text_size(rems(1.15))
                        .line_height(gpui::relative(1.4))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title.into()),
                )
                .child(
                    div()
                        .mt(rems(0.25))
                        .truncate()
                        .text_size(rems(0.8))
                        .line_height(gpui::relative(1.5))
                        .text_color(theme.muted_foreground)
                        .child(description.into()),
                ),
        )
        .children(close)
}

/// The column an editor's sections scroll in, between its header and its action bar.
pub(crate) fn editor_body(id: impl Into<gpui::ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(rems(1.25))
        .pt(rems(0.2))
        .px(rems(EDITOR_INSET))
        .pb(rems(1.25))
}

/// A section of a form: a rule, its heading over what it is for, and the fields added to it.
pub(crate) fn form_section(title: &'static str, description: &'static str, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .flex_none()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(rems(1.))
        .pt(rems(1.25))
        .border_t_1()
        .border_color(theme.border)
        .child(
            div()
                .child(
                    div()
                        .text_size(rems(0.95))
                        .line_height(gpui::relative(1.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title),
                )
                .child(
                    div()
                        .mt(rems(0.35))
                        .text_size(rems(0.8))
                        .line_height(gpui::relative(1.6))
                        .text_color(theme.muted_foreground)
                        .child(description),
                ),
        )
}

/// A group of a form's controls in a box of its own, under the box's name.
pub(crate) fn form_box(title: &'static str, cx: &App) -> Div {
    div()
        .flex_none()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(rems(0.75))
        .p(rems(1.))
        .border_1()
        .border_color(cx.theme().border)
        .rounded(rems(0.5))
        .child(
            div()
                .text_size(rems(0.875))
                .font_weight(FontWeight::MEDIUM)
                .child(title),
        )
}

/// A control under its label.
pub(crate) fn field(label: impl Into<SharedString>, control: impl IntoElement) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(rems(0.5))
        .child(field_label(label))
        .child(control)
}

pub(crate) fn field_label(label: impl Into<SharedString>) -> Div {
    div()
        .text_size(rems(0.875))
        .line_height(gpui::relative(1.4))
        .font_weight(FontWeight::MEDIUM)
        .child(label.into())
}

/// Fields side by side, each as wide as the next.
pub(crate) fn field_row() -> Div {
    div().grid().grid_cols(2).gap(rems(1.))
}

/// A line that explains the control above it.
pub(crate) fn hint(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .text_size(rems(0.75))
        .line_height(gpui::relative(1.5))
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// What ends an editor: the state of what it edits, and its buttons at the right.
pub(crate) fn action_bar(state: impl Into<SharedString>, buttons: Div, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .flex_none()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap(rems(0.8))
        .px(rems(EDITOR_INSET))
        .py(rems(1.))
        .border_t_1()
        .border_color(theme.border)
        .bg(theme.group_box)
        .child(hint(state, cx).min_w_0())
        .child(buttons.flex().flex_wrap().justify_end().gap(rems(0.5)))
}

/// The label of one of an action bar's buttons, at the size the web interface sets its buttons in.
pub(crate) fn button_label(label: impl Into<SharedString>) -> Div {
    div()
        .flex_none()
        .text_size(rems(0.875))
        .line_height(gpui::relative(1.))
        .child(label.into())
}

/// The shadow a drawer casts on the window to its left.
pub(crate) fn drawer_shadow() -> Vec<gpui::BoxShadow> {
    vec![gpui::BoxShadow {
        color: gpui::hsla(0., 0., 0., 0.18),
        offset: gpui::point(px(-12.), px(0.)),
        blur_radius: px(32.),
        spread_radius: px(0.),
    }]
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
