//! The Settings window's own blocks, at the web interface's measures: a category's sections, the grouped rows of preferences,
//! a switch, a segmented choice, a select's size, the category column and the disclosure of notices.
use super::ActivateChoice;
use crate::ui;
use gpui::{
    AnyElement, App, ClickEvent, Div, ElementId, FontWeight, SharedString, Stateful, Window, div,
    prelude::*, px, relative, rems,
};
use gpui_component::ActiveTheme;
use std::rc::Rc;

/// The width of the category column.
pub(super) const NAVIGATION_WIDTH: f32 = 12.75;
/// The space between a category's sections.
pub(super) const PANE_GAP: f32 = 1.6;

/// What a press or the keyboard does to one of the window's own controls.
pub(super) type Activate = Rc<dyn Fn(&mut Window, &mut App)>;

/// A temporary non-tab-stop at the start of the match. Once layout is known,
/// move to its first control (or the enclosing palette card) without activating it.
pub(crate) fn search_marker(name: &str, card: bool, cx: &App) -> Option<Div> {
    let jump = cx.global::<super::Settings>().jump.as_ref().filter(|jump| {
        matches!(&jump.target, super::JumpTarget::Found(target) if *target == name || crate::i18n::tr(target) == name)
    })?;
    Some(marker(jump, Some(card), cx))
}

/// The mark over the row of the AI access lists the window was opened on. The row is brought into view once layout is known;
/// the keyboard stays where it was, so that no key pressed next lands on the button that changes the row's access.
#[cfg(feature = "owned-core")]
pub(super) fn row_marker(target: &super::AiTarget, cx: &App) -> Option<Div> {
    let jump = cx.global::<super::Settings>().jump.as_ref().filter(|jump| {
        matches!(&jump.target, super::JumpTarget::Row(row) if row == target)
    })?;
    Some(marker(jump, None, cx))
}

/// The tint over what `jump` goes to, which scrolls there once. `focus` moves the keyboard to the first control after the mark,
/// or to the card around it when it is `true`.
fn marker(jump: &super::SearchJump, focus: Option<bool>, cx: &App) -> Div {
    let marker = jump.marker.clone();
    let tint = ui::mix(cx.theme().primary, gpui::transparent_black(), 0.12);
    div().absolute().inset_0().bg(tint).when(jump.pending, |layer| {
        let handle = marker.clone();
        layer.child(div().track_focus(&handle).size_full().child(gpui::canvas(
            move |bounds, window, _| {
                let marker = marker.clone();
                window.on_next_frame(move |window, cx| {
                    let settings = cx.global_mut::<super::Settings>();
                    if settings.window != Some(window.window_handle()) { return }
                    let Some(jump) = settings.jump.as_mut().filter(|j| j.pending && j.marker == marker) else { return };
                    jump.pending = false;
                    let scroll = &jump.scroll;
                    let y = scroll.offset().y + scroll.bounds().origin.y - bounds.origin.y + px(16.);
                    scroll.set_offset(gpui::point(px(0.), y.clamp(-scroll.max_offset().height, px(0.))));
                    if let Some(card) = focus {
                        marker.focus(window);
                        if card {
                            window.focus_prev();
                        } else {
                            window.focus_next();
                        }
                    }
                    window.refresh();
                });
            },
            |_, _, _, _| {},
        ).size_full()))
    })
}

/// The column a category's sections stand in, a little apart.
pub(super) fn pane() -> Div {
    div().w_full().min_w_0().flex().flex_col().gap(rems(PANE_GAP))
}

/// A section of a category: a rule above it unless it comes first, its heading over what it is for, then what it holds.
pub(crate) fn section(
    title: impl Into<SharedString>,
    description: Option<&'static str>,
    first: bool,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    let title = title.into();
    div().relative().children(search_marker(&title, false, cx))
        .flex_none()
        .min_w_0()
        .flex()
        .flex_col()
        .when(!first, |section| {
            section.pt(rems(1.1)).border_t_1().border_color(theme.border)
        })
        .child(
            div()
                .mb(rems(0.7))
                .min_w_0()
                .child(
                    div()
                        .text_size(rems(0.95))
                        .line_height(relative(1.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title),
                )
                .children(description.map(|description| {
                    div()
                        .max_w(rems(42.))
                        .mt(rems(0.35))
                        .text_size(rems(0.8))
                        .line_height(relative(1.6))
                        .text_color(theme.muted_foreground)
                        .child(description)
                })),
        )
}

/// Rows of preferences in a card of their own, a hairline between each two.
pub(crate) fn group(rows: impl IntoIterator<Item = AnyElement>, cx: &App) -> Div {
    let theme = cx.theme();
    let border = theme.border;
    div()
        .flex_none()
        .min_w_0()
        .flex()
        .flex_col()
        .border_1()
        .border_color(border)
        .rounded(rems(0.5))
        .bg(theme.group_box)
        .overflow_hidden()
        .children(rows.into_iter().enumerate().map(move |(index, row)| {
            div()
                .when(index > 0, |row| row.border_t_1().border_color(border))
                .child(row)
        }))
}

/// Let wide controls move below the label before the description gets squeezed.
pub(crate) fn row(
    label: impl Into<SharedString>,
    description: Option<SharedString>,
    control: impl IntoElement,
    cx: &App,
) -> AnyElement {
    let muted = cx.theme().muted_foreground;
    let label = label.into();
    div().relative().children(search_marker(&label, false, cx))
        .min_h(rems(3.4))
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap(rems(1.))
        .p(rems(0.8))
        .child(
            div()
                .flex_1()
                .min_w(rems(10.))
                .child(
                    div()
                        .text_size(rems(0.875))
                        .line_height(relative(1.5))
                        .child(label),
                )
                .children(description.map(|description| {
                    div()
                        .mt(rems(0.25))
                        .text_size(rems(0.75))
                        .line_height(relative(1.6))
                        .text_color(muted)
                        .child(description)
                })),
        )
        .child(div().flex_none().flex().items_center().child(control))
        .into_any_element()
}

/// One of the window's own controls that Tab reaches and Enter or Space presses, as a press of the mouse does.
fn control(id: impl Into<ElementId>, activate: Activate) -> Stateful<Div> {
    let click = activate.clone();
    div()
        .key_context("SettingsChoice")
        .id(id)
        .tab_index(0)
        .on_action(move |_: &ActivateChoice, window, cx| activate(window, cx))
        .on_click(move |event, window, cx| {
            if matches!(event, ClickEvent::Mouse(_)) {
                click(window, cx);
            }
        })
}

/// A switch as the web interface draws it: a pill of the primary colour when on, its knob at the side it is turned to.
pub(crate) fn switch(
    id: impl Into<ElementId>,
    on: bool,
    disabled: bool,
    toggle: impl Fn(&mut Window, &mut App) + 'static,
    cx: &App,
) -> AnyElement {
    let theme = cx.theme();
    let dark = theme.mode.is_dark();
    let ground = if on {
        theme.primary
    } else if dark {
        theme.input.opacity(0.8)
    } else {
        theme.input
    };
    let knob = match (dark, on) {
        (false, _) => theme.background,
        (true, true) => theme.primary_foreground,
        (true, false) => theme.foreground,
    };
    let ring = theme.ring;
    let knob = div()
        .absolute()
        .top(px(0.2))
        .left(px(if on { 14. } else { 0. }))
        .size(px(16.))
        .rounded_full()
        .bg(knob);
    let pill = div()
        .relative()
        .flex_none()
        .w(px(32.))
        .h(px(18.4))
        .border_1()
        .border_color(gpui::transparent_black())
        .rounded_full()
        .bg(ground)
        .child(knob);
    if disabled {
        return div().id(id).opacity(0.5).child(pill).into_any_element();
    }
    control(id, Rc::new(toggle))
        .cursor_pointer()
        .rounded_full()
        .border_1()
        .border_color(gpui::transparent_black())
        .focus(move |style| style.border_color(ring))
        .child(pill)
        .into_any_element()
}

/// Options side by side on the muted ground, the chosen one raised on the background.
pub(super) fn segmented(
    id: &'static str,
    options: Vec<(&'static str, &'static str, bool, Activate)>,
    cx: &App,
) -> Div {
    let theme = cx.theme();
    let (background, foreground, muted, ring) = (
        theme.background,
        theme.foreground,
        theme.muted_foreground,
        theme.ring,
    );
    div()
        .flex()
        .items_center()
        .gap(rems(0.125))
        .p(rems(0.125))
        .rounded(rems(0.4))
        .bg(theme.muted)
        .children(
            options
                .into_iter()
                .enumerate()
                .map(move |(index, (icon, label, chosen, activate))| {
                    control(ElementId::NamedInteger(id.into(), index as u64), activate)
                        .flex()
                        .items_center()
                        .gap(rems(0.375))
                        .px(rems(0.625))
                        .py(rems(0.25))
                        .border_1()
                        .border_color(gpui::transparent_black())
                        .rounded(px(5.))
                        .text_size(rems(0.875))
                        .line_height(relative(1.43))
                        .focus(move |style| style.border_color(ring))
                        .when(chosen, |option| {
                            option.bg(background).text_color(foreground).shadow_sm()
                        })
                        .when(!chosen, |option| option.text_color(muted))
                        .group(ui::HOVER)
                        .child(ui::hover_tint((!chosen).then_some(foreground), move || ui::icon(icon).size(rems(0.875))))
                        .child(ui::hover_tint((!chosen).then_some(foreground), move || label))
                }),
        )
}

/// A choice the keyboard can make, drawn however the caller draws it.
pub(super) fn choice(id: impl Into<ElementId>, activate: Activate) -> Stateful<Div> {
    control(id, activate).cursor_pointer()
}

/// A select of a preference row, at the web interface's size.
pub(super) fn select_size<E: gpui::Styled>(control: E) -> E {
    control.w(rems(10.5)).h(rems(2.2)).text_size(rems(0.8))
}

/// A heading that shows or hides what follows it, as the web interface's disclosures do.
pub(super) fn disclosure(
    id: &'static str,
    label: &'static str,
    open: bool,
    toggle: impl Fn(&mut Window, &mut App) + 'static,
    cx: &App,
) -> Stateful<Div> {
    let foreground = cx.theme().foreground;
    choice(id, Rc::new(toggle))
        .flex()
        .items_center()
        .gap(rems(0.25))
        .group(ui::HOVER)
        .child(ui::hover_tint(Some(foreground), move || ui::icon(if open { "chevron-down" } else { "chevron-right" }).size(rems(0.75))))
        .child(ui::hover_tint(Some(foreground), move || label))
}

/// A row of the category column: its icon and name, and a dot when it needs attention.
pub(super) fn navigation_item(
    id: impl Into<ElementId>,
    icon: &'static str,
    label: &'static str,
    current: bool,
    attention: bool,
    activate: Activate,
    cx: &App,
) -> Stateful<Div> {
    let theme = cx.theme();
    let (foreground, hover, ring) = (theme.foreground, theme.muted, theme.ring);
    control(id, activate)
        .tab_index(1)
        .flex()
        .items_center()
        .gap(rems(0.6))
        .my(rems(0.1))
        .p(rems(0.55))
        .border_1()
        .border_color(gpui::transparent_black())
        .rounded(rems(0.4))
        .cursor_pointer()
        .text_size(rems(0.8))
        .line_height(relative(1.5))
        .focus(move |item| item.border_color(ring))
        .when(current, |item| {
            item.bg(ui::mix(theme.primary, gpui::transparent_black(), 0.12))
                .text_color(foreground)
        })
        .when(!current, |item| item.text_color(theme.muted_foreground).hover(move |item| item.bg(hover)))
        .group(ui::HOVER)
        .child(ui::hover_tint((!current).then_some(foreground), move || ui::icon(icon).size(rems(1.))).flex_none())
        // The name takes the free width. An automatic margin on the dot would do so too, but the layout drops the gaps of a row
        // that holds one.
        .child(div().flex_1().min_w_0().truncate().child(ui::hover_tint((!current).then_some(foreground), move || label)))
        .when(attention, |item| item.child(div().flex_none().child(ui::dot(theme.primary))))
}

/// The heading above a group of the category column.
pub(super) fn navigation_heading(label: &'static str, cx: &App) -> Div {
    div()
        .px(rems(0.55))
        .pb(rems(0.4))
        .text_size(rems(0.7))
        .font_weight(FontWeight::MEDIUM)
        .text_color(cx.theme().muted_foreground)
        .child(label)
}

/// The square tile a product mark or a symbol sits on beside a heading.
#[cfg(feature = "owned-core")]
pub(crate) fn symbol(icon: &str, cx: &App) -> Div {
    let theme = cx.theme();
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
        .child(ui::icon(icon).size(rems(1.25)).text_color(theme.muted_foreground))
}

/// A line under a group that explains it.
pub(crate) fn footnote(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .text_size(rems(0.75))
        .line_height(relative(1.625))
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// What a panel shows while it reads, has nothing, or failed to read.
#[cfg(feature = "owned-core")]
pub(super) fn task_state(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .flex()
        .flex_col()
        .items_start()
        .gap(rems(0.6))
        .py(rems(1.5))
        .text_size(rems(0.85))
        .line_height(relative(1.6))
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}
