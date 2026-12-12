//! What a page of the library window is laid out with, each at the web interface's measures: the page's column and header, its
//! notices and bordered lists, badges, tabs, buttons, and the layer a dialog or a drawer stands in over the whole window.
use super::{DRAWER_WIDTH, EDITOR_INSET, PAGE_INSET, drawer_shadow, icon, mix};
use gpui::{
    AnyElement, App, Div, ElementId, FontWeight, Hsla, SharedString, Stateful, Window, div,
    prelude::*, px, relative, rems,
};
use gpui_component::{
    ActiveTheme, Sizable,
    button::{Button, ButtonVariants},
};

/// The column a page scrolls in: its header first, then its sections.
pub(crate) fn page(id: impl Into<ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .size_full()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(rems(1.25))
        .pt(rems(1.4))
        .px(rems(PAGE_INSET))
        .pb(rems(2.))
}

/// A page's header: its title with the number of what it lists, a line on what the page is for, and its actions at the right.
pub(crate) fn page_header(
    title: impl Into<SharedString>,
    count: Option<usize>,
    description: Option<SharedString>,
    actions: Option<Div>,
    cx: &App,
) -> Div {
    page_header_under(None, title, count, description, actions, cx)
}

/// A page's header with the trail of where the page is above its title.
pub(crate) fn page_header_under(
    breadcrumb: Option<AnyElement>,
    title: impl Into<SharedString>,
    count: Option<usize>,
    description: Option<SharedString>,
    actions: Option<Div>,
    cx: &App,
) -> Div {
    let muted = cx.theme().muted_foreground;
    let heading = div()
        .min_w_0()
        .children(breadcrumb)
        .child(
            div()
                .flex()
                .items_baseline()
                .gap(rems(0.6))
                .text_size(rems(1.333333))
                .line_height(relative(1.4))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into())
                .children(count.map(|count| {
                    div()
                        .text_size(rems(0.8))
                        .font_weight(FontWeight::NORMAL)
                        .text_color(muted)
                        .child(count.to_string())
                })),
        )
        .children(description.map(|description| {
            div()
                .max_w(rems(40.))
                .mt(rems(0.4))
                .text_size(rems(0.85))
                .line_height(relative(1.6))
                .text_color(muted)
                .child(description)
        }));
    div()
        .flex_none()
        .flex()
        .flex_wrap()
        .items_start()
        .justify_between()
        .gap_x(rems(1.))
        .gap_y(rems(0.8))
        .child(heading)
        .children(actions.map(|actions| actions.flex().flex_wrap().items_center().gap(rems(0.5))))
}

/// A section of a page under a rule: its heading over what it is for, with the section's own action at the right.
pub(crate) fn section(
    title: impl Into<SharedString>,
    description: Option<SharedString>,
    action: Option<AnyElement>,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    let heading = div()
        .flex_1()
        .min_w_0()
        .child(
            div()
                .text_size(rems(0.95))
                .line_height(relative(1.5))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
        .children(description.map(|description| {
            div()
                .max_w(rems(42.))
                .mt(rems(0.35))
                .text_size(rems(0.8))
                .line_height(relative(1.6))
                .text_color(theme.muted_foreground)
                .child(description)
        }));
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
                .flex()
                .flex_wrap()
                .items_start()
                .justify_between()
                .gap(rems(0.75))
                .child(heading)
                .children(action),
        )
}

/// A box that tells of a state and what to do about it.
pub(crate) fn notice(cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .flex()
        .flex_col()
        .items_start()
        .gap(rems(0.65))
        .p(rems(1.))
        .border_1()
        .border_color(theme.border)
        .rounded(rems(0.6))
        .bg(mix(theme.muted, theme.group_box, 0.35))
        .text_size(rems(0.85))
        .line_height(relative(1.6))
}

/// What went wrong, in a box of the danger colour, with what answers it beside the words.
pub(crate) fn alert(text: impl Into<SharedString>, action: Option<AnyElement>, cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(rems(0.5))
        .p(rems(0.75))
        .border_1()
        .border_color(mix(theme.danger, gpui::transparent_black(), 0.3))
        .rounded(rems(0.5))
        .text_size(rems(0.875))
        .line_height(relative(1.45))
        .text_color(theme.danger)
        .child(div().min_w_0().child(text.into()))
        .children(action)
}

/// What a page shows in place of a list it has nothing for: a dashed box around a symbol, a line and what to do next.
pub(crate) fn placeholder(
    icon_name: &str,
    title: impl Into<SharedString>,
    hint: impl Into<SharedString>,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    div()
        .flex()
        .flex_col()
        .items_center()
        .gap(rems(0.75))
        .px(rems(1.5))
        .py(rems(3.5))
        .border_1()
        .border_dashed()
        .border_color(theme.border)
        .rounded(rems(0.7))
        .child(icon(icon_name).size(rems(1.75)).text_color(theme.muted_foreground))
        .child(
            div()
                .text_size(rems(0.875))
                .font_weight(FontWeight::MEDIUM)
                .child(title.into()),
        )
        .child(
            div()
                .max_w(rems(24.))
                .text_center()
                .text_size(rems(0.875))
                .line_height(relative(1.45))
                .text_color(theme.muted_foreground)
                .child(hint.into()),
        )
}

/// A bordered list of rows under a row of column names.
pub(crate) fn table(cx: &App) -> Div {
    div()
        .flex()
        .flex_col()
        .border_1()
        .border_color(cx.theme().border)
        .rounded(rems(0.5))
        .overflow_hidden()
        .text_size(rems(0.875))
}

/// The row that names a table's columns. Its cells are added as [`cell`]s.
pub(crate) fn table_head(cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .flex()
        .items_center()
        .border_b_1()
        .border_color(theme.border)
        .bg(mix(theme.muted, gpui::transparent_black(), 0.3))
        .text_size(rems(0.75))
        .font_weight(FontWeight::MEDIUM)
        .text_color(theme.muted_foreground)
}

/// One of a table's rows. `last` leaves out the line under it.
pub(crate) fn table_row(id: impl Into<ElementId>, last: bool, cx: &App) -> Stateful<Div> {
    let theme = cx.theme();
    let hover = mix(theme.muted, gpui::transparent_black(), 0.2);
    div()
        .id(id)
        .flex()
        .items_center()
        .when(!last, |row| row.border_b_1().border_color(theme.border))
        .hover(move |row| row.bg(hover))
}

/// A cell of a table's row, or of its head.
pub(crate) fn cell() -> Div {
    div().min_w_0().px(rems(1.)).py(rems(0.75))
}

/// The second line of a cell: smaller, and muted.
pub(crate) fn detail(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .mt(rems(0.25))
        .truncate()
        .text_size(rems(0.75))
        .line_height(relative(1.35))
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// How a badge is coloured.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    /// On the muted ground.
    Secondary,
    /// A line around plain text.
    Outline,
    /// Tinted with the danger colour.
    Danger,
}

/// A rounded label of a word or two.
pub(crate) fn badge(label: impl Into<SharedString>, tone: Tone, cx: &App) -> Div {
    let theme = cx.theme();
    let (ground, text, line) = match tone {
        Tone::Secondary => (theme.secondary, theme.secondary_foreground, gpui::transparent_black()),
        Tone::Outline => (gpui::transparent_black(), theme.foreground, theme.border),
        Tone::Danger => (
            mix(theme.danger, gpui::transparent_black(), 0.2),
            theme.danger,
            gpui::transparent_black(),
        ),
    };
    div()
        .flex_none()
        .h(rems(1.25))
        .px(rems(0.5))
        .flex()
        .items_center()
        .justify_center()
        .border_1()
        .border_color(line)
        .rounded(rems(1.3))
        .bg(ground)
        .text_size(rems(0.75))
        .line_height(relative(1.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(text)
        .child(label.into())
}

/// The small round mark of a state, in the state's colour.
pub(crate) fn dot(color: Hsla) -> Div {
    div().flex_none().size(rems(0.375)).rounded_full().bg(color)
}

/// The tabs that choose one of a page's parts. `choose` is told which was pressed.
pub(crate) fn tabs(
    id: &'static str,
    labels: &[&'static str],
    chosen: usize,
    choose: impl Fn(usize, &mut Window, &mut App) + 'static,
    cx: &App,
) -> Div {
    tabs_with_disabled(id, labels, chosen, false, choose, cx)
}

pub(crate) fn tabs_with_disabled(
    id: &'static str,
    labels: &[&'static str],
    chosen: usize,
    disabled: bool,
    choose: impl Fn(usize, &mut Window, &mut App) + 'static,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    let (muted, foreground, input) = (theme.muted_foreground, theme.foreground, theme.input);
    let choose = std::rc::Rc::new(choose);
    div().flex().child(
        div()
            .h(rems(2.))
            .p(px(3.))
            .flex()
            .items_center()
            .rounded(rems(0.5))
            .bg(theme.muted)
            .children(labels.iter().enumerate().map(|(index, label)| {
                let choose = choose.clone();
                div()
                    .id(ElementId::NamedInteger(id.into(), index as u64))
                    .h_full()
                    .px(rems(0.375))
                    .flex()
                    .items_center()
                    .justify_center()
                    .border_1()
                    .rounded(rems(0.4))
                    .when(disabled, |tab| tab.opacity(0.5))
                    .when(!disabled, |tab| tab.cursor_pointer())
                    .text_size(rems(0.875))
                    .font_weight(FontWeight::MEDIUM)
                    .when(index == chosen, |tab| {
                        tab.border_color(input)
                            .bg(mix(input, gpui::transparent_black(), 0.3))
                            .text_color(foreground)
                    })
                    .when(index != chosen, |tab| {
                        tab.border_color(gpui::transparent_black()).text_color(muted)
                    })
                    .group(super::HOVER)
                    .when(!disabled, |tab| tab.on_click(move |_, window, cx| choose(index, window, cx)))
                    .child({
                        let label = *label;
                        super::hover_tint((index != chosen && !disabled).then_some(foreground), move || label)
                    })
            })),
    )
}

/// What a button holds at the web interface's sizes: an icon, if it has one, before its label.
fn button_content(icon_name: Option<&str>, label: SharedString, text: f32, symbol: f32) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(rems(0.375))
        .text_size(rems(text))
        .line_height(relative(1.))
        .font_weight(FontWeight::MEDIUM)
        .children(icon_name.map(|name| icon(name).size(rems(symbol))))
        .child(label)
}

/// A button of the web interface's usual size. The caller gives it its kind (`primary`, `outline`, `ghost`) and its click.
pub(crate) fn button(
    id: impl Into<ElementId>,
    icon_name: Option<&str>,
    label: impl Into<SharedString>,
) -> Button {
    Button::new(id)
        .h(rems(2.))
        .px(rems(0.625))
        .child(button_content(icon_name, label.into(), 0.875, 1.))
}

/// A button of the web interface's small size, as a row of a list holds.
pub(crate) fn small_button(
    id: impl Into<ElementId>,
    icon_name: Option<&str>,
    label: impl Into<SharedString>,
) -> Button {
    Button::new(id)
        .small()
        .h(rems(1.75))
        .px(rems(0.625))
        .child(button_content(icon_name, label.into(), 0.8, 0.875))
}

/// A small button that is its icon alone, as a row's own actions are.
pub(crate) fn icon_button(id: impl Into<ElementId>, icon_name: &str, tooltip: &'static str) -> Button {
    Button::new(id)
        .ghost()
        .small()
        .size(rems(1.75))
        .icon(icon(icon_name).size(rems(0.875)))
        .tooltip(tooltip)
}

/// A page's search: a field of the usual height with the search symbol before what is typed.
pub(crate) fn search_field(state: &gpui::Entity<gpui_component::input::InputState>, cx: &App) -> impl IntoElement {
    gpui_component::input::Input::new(state)
        .h(rems(2.))
        .text_size(rems(0.875))
        .prefix(icon("search").text_color(cx.theme().muted_foreground))
}

/// A layer over the whole window, wherever in the window the view that shows it is drawn.
/// A press on the dimmed part calls `dismiss`.
pub(crate) fn layer(
    id: impl Into<ElementId>,
    window: &Window,
    dismiss: impl Fn(&mut Window, &mut App) + 'static,
    content: impl IntoElement,
) -> impl IntoElement {
    layer_with_scrim(id, window, 0.2, dismiss, content)
}

pub(crate) fn layer_with_scrim(
    id: impl Into<ElementId>,
    window: &Window,
    opacity: f32,
    dismiss: impl Fn(&mut Window, &mut App) + 'static,
    content: impl IntoElement,
) -> impl IntoElement {
    let size = window.viewport_size();
    gpui::deferred(
        gpui::anchored()
            .position(gpui::point(px(0.), px(0.)))
            .snap_to_window()
            .child(
                div()
                    .id(id)
                    .occlude()
                    .relative()
                    .w(size.width)
                    .h(size.height)
                    .bg(gpui::hsla(0., 0., 0., opacity))
                    .on_click(move |_, window, cx| dismiss(window, cx))
                    .child(content),
            ),
    )
    .with_priority(1)
}

/// A dialog in the middle of a [`layer`]: `width` rems wide at most, as tall as its parts up to the window's height. Its parts
/// are a [`dialog_header`], a [`dialog_body`] and a [`dialog_footer`].
pub(crate) fn dialog(
    id: impl Into<ElementId>,
    width: f32,
    parts: impl IntoIterator<Item = AnyElement>,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    div().size_full().p(rems(1.)).flex().items_center().justify_center().child(
        div()
            .id(id)
            .w(rems(width))
            .max_w_full()
            .max_h_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .border_1()
            .border_color(mix(theme.foreground, gpui::transparent_black(), 0.1))
            .rounded(rems(0.7))
            .bg(theme.popover)
            .text_size(rems(0.875))
            .shadow_lg()
            // A press inside the dialog is not a press on what it dims.
            .on_click(|_, _, cx| cx.stop_propagation())
            .children(parts),
    )
}

/// A dialog's title over a line on what it is for.
pub(crate) fn dialog_header(
    title: impl Into<SharedString>,
    description: Option<SharedString>,
    cx: &App,
) -> Div {
    div()
        .flex_none()
        .flex()
        .flex_col()
        .gap(rems(0.4))
        .pt(rems(1.3))
        .pl(rems(EDITOR_INSET))
        .pr(rems(2.7))
        .pb(rems(1.1))
        .child(
            div()
                .text_size(rems(1.15))
                .line_height(relative(1.4))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
        .children(description.map(|description| {
            div()
                .text_size(rems(0.8))
                .line_height(relative(1.6))
                .text_color(cx.theme().muted_foreground)
                .child(description)
        }))
}

/// The part of a dialog that scrolls, between its header and its footer.
pub(crate) fn dialog_body(id: impl Into<ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(rems(1.))
        .pt(rems(0.1))
        .px(rems(EDITOR_INSET))
        .pb(rems(1.25))
}

/// What ends a dialog: its buttons at the right, over the card's ground.
pub(crate) fn dialog_footer(buttons: Div, cx: &App) -> Div {
    let theme = cx.theme();
    buttons
        .flex_none()
        .flex()
        .flex_wrap()
        .justify_end()
        .gap(rems(0.5))
        .px(rems(EDITOR_INSET))
        .py(rems(1.))
        .border_t_1()
        .border_color(theme.border)
        .bg(theme.group_box)
}

/// A drawer at the right edge of a [`layer`], as tall as the window, for an editor or a record's details.
pub(crate) fn drawer(id: impl Into<ElementId>, content: impl IntoElement, cx: &App) -> Stateful<Div> {
    div()
        .id(id)
        .absolute()
        .top_0()
        .bottom_0()
        .right_0()
        .w(rems(DRAWER_WIDTH))
        .max_w_full()
        .border_l_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().popover)
        .shadow(drawer_shadow())
        // A press inside the drawer is not a press on what it dims.
        .on_click(|_, _, cx| cx.stop_propagation())
        .child(content)
}

/// The steps of a workflow, the current one marked and those behind it checked. Progress only describes: each step's own
/// action moves it on.
pub(crate) fn workflow_steps(steps: &[&'static str], current: usize, complete: bool, cx: &App) -> Div {
    let theme = cx.theme();
    let count = steps.len();
    div()
        .flex()
        .gap(rems(1.))
        .pt(rems(0.25))
        .pb(rems(0.5))
        .children(steps.iter().enumerate().map(|(index, step)| {
            let done = complete || index < current;
            let now = !complete && index == current;
            let number = div()
                .size(rems(1.7))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .border_1()
                .rounded_full()
                .text_size(rems(0.75))
                .map(|number| {
                    if now {
                        number
                            .border_color(theme.primary)
                            .bg(theme.primary)
                            .text_color(theme.primary_foreground)
                            .child((index + 1).to_string())
                    } else if done {
                        number
                            .border_color(mix(theme.primary, theme.border, 0.3))
                            .bg(mix(theme.primary, theme.group_box, 0.06))
                            .text_color(theme.primary)
                            .child(icon("check").size(rems(0.875)))
                    } else {
                        number.border_color(theme.border).child((index + 1).to_string())
                    }
                });
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .gap(rems(0.55))
                .text_size(rems(0.8))
                .text_color(if now { theme.foreground } else { theme.muted_foreground })
                .when(now, |step| step.font_weight(FontWeight::MEDIUM))
                .child(number)
                .child(div().flex_none().child(*step))
                .when(index + 1 < count, |step| {
                    step.child(div().h(px(1.)).min_w(rems(0.5)).flex_1().ml(rems(0.3)).bg(theme.border))
                })
        }))
}
