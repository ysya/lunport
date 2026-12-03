//! The pieces the Sync and Import pages are laid out with at the web interface's measures, which the shared blocks do not have:
//! the workflow page's column, a disclosure, a bordered box, the steps of a workflow, a review list and the bar of a form's actions.
use crate::ui;
use gpui::{
    AnyElement, App, Div, ElementId, FontWeight, SharedString, Stateful, Window, div, prelude::*,
    px, relative, rems,
};
use gpui_component::ActiveTheme;

/// The column of a page that walks through a task: as wide as the window allows up to 54 rems, scrolling at the window's edge.
pub(in crate::workspace) fn workflow_page(id: impl Into<ElementId>, content: impl IntoIterator<Item = AnyElement>) -> Stateful<Div> {
    // A width of its own, narrowed only by a narrower window, rather than a share of the page: the page scrolls, so a share
    // would be measured against what the column holds and the column would be only as wide as its widest line.
    div().id(id).size_full().overflow_y_scroll().child(
        div()
            .w(rems(54.))
            .max_w_full()
            .flex()
            .flex_col()
            .gap(rems(1.5))
            .pt(rems(1.4))
            .px(rems(ui::PAGE_INSET))
            .pb(rems(2.))
            .children(content.into_iter().map(|part| div().flex_none().min_w_0().child(part))),
    )
}

/// A line of text at the web interface's small size, muted when it only explains.
pub(in crate::workspace) fn text(text: impl Into<SharedString>, muted: bool, cx: &App) -> Div {
    div()
        .text_size(rems(0.875))
        .line_height(relative(1.45))
        .when(muted, |line| line.text_color(cx.theme().muted_foreground))
        .child(text.into())
}

/// A line of text at the web interface's extra small size, muted.
pub(in crate::workspace) fn small(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .text_size(rems(0.75))
        .line_height(relative(1.35))
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// An identifier as the web interface sets one: extra small, muted and in the fixed-width family.
pub(in crate::workspace) fn code(text: impl Into<SharedString>, cx: &App) -> Div {
    small(text, cx).font_family(ui::mono(cx))
}

/// What a task could not do, under a rule of the danger colour at its left.
pub(in crate::workspace) fn task_error(text: impl Into<SharedString>, cx: &App) -> Div {
    let danger = cx.theme().danger;
    div()
        .border_l_2()
        .border_color(danger)
        .px(rems(0.8))
        .py(rems(0.6))
        .text_size(rems(0.85))
        .line_height(relative(1.5))
        .text_color(danger)
        .child(text.into())
}

/// The web interface's notice box, whose parts are as wide as the box.
pub(in crate::workspace) fn card(cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .flex()
        .flex_col()
        .p(rems(1.))
        .border_1()
        .border_color(theme.border)
        .rounded(rems(0.6))
        .bg(ui::mix(theme.muted, theme.group_box, 0.35))
        .text_size(rems(0.85))
        .line_height(relative(1.6))
}

/// A bordered box of a few related lines and their actions, as wide as the box it is in.
pub(in crate::workspace) fn boxed(radius: f32, cx: &App) -> Div {
    div()
        .flex()
        .flex_col()
        .p(rems(0.75))
        .border_1()
        .border_color(cx.theme().border)
        .rounded(rems(radius))
}

/// A summary that shows or hides what follows it, as the web interface's `details` do. `toggle` is told of a press.
pub(in crate::workspace) fn disclosure(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    open: bool,
    size: f32,
    toggle: impl Fn(&mut Window, &mut App) + 'static,
    cx: &App,
) -> Stateful<Div> {
    let (muted, foreground) = (cx.theme().muted_foreground, cx.theme().foreground);
    div()
        .id(id)
        .flex()
        .items_center()
        .gap(rems(0.35))
        .cursor_pointer()
        .text_size(rems(size))
        .line_height(relative(1.45))
        .text_color(muted)
        .hover(move |summary| summary.text_color(foreground))
        .on_click(move |_, window, cx| toggle(window, cx))
        .child(ui::icon(if open { "chevron-down" } else { "chevron-right" }).size(rems(0.75)))
        .child(label.into())
}

/// The steps of a workflow, the current one marked and those behind it checked. Progress only describes: each step's own
/// action moves it on.
pub(in crate::workspace) fn workflow_steps(steps: &[&'static str], current: usize, complete: bool, cx: &App) -> Div {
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
                            .border_color(ui::mix(theme.primary, theme.border, 0.3))
                            .bg(ui::mix(theme.primary, theme.group_box, 0.06))
                            .text_color(theme.primary)
                            .child(ui::icon("check").size(rems(0.875)))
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

/// A list of what a review shows, between two rules. Its rows are [`review_row`]s.
pub(in crate::workspace) fn review_list(rows: Vec<AnyElement>, cx: &App) -> Div {
    let line = cx.theme().border;
    div()
        .flex()
        .flex_col()
        .border_t_1()
        .border_b_1()
        .border_color(line)
        .children(rows.into_iter().enumerate().map(move |(index, row)| {
            div().when(index > 0, |row| row.border_t_1().border_color(line)).child(row)
        }))
}

/// One row of a review list: what it is at the left, a note or an action at the right.
pub(in crate::workspace) fn review_row() -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_start()
        .justify_between()
        .gap_x(rems(1.))
        .gap_y(rems(0.6))
        .py(rems(0.85))
}

/// The bar under a form: a hint at the left, its buttons at the right.
pub(in crate::workspace) fn action_bar(hint: Option<SharedString>, buttons: Div, cx: &App) -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap(rems(0.8))
        .py(rems(1.))
        .border_t_1()
        .border_color(cx.theme().border)
        .children(hint.map(|hint| ui::hint(hint, cx).min_w_0()))
        .child(buttons.ml_auto().flex().flex_wrap().justify_end().gap(rems(0.5)))
}
