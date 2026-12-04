use std::rc::Rc;

use gpui::{
    Action, AnyElement, App, AppContext, Bounds, Context, Corner, DismissEvent, Empty, Entity,
    EventEmitter, HighlightStyle, InteractiveElement as _, IntoElement, ParentElement, Pixels,
    Point, Render, RenderOnce, SharedString, Size, Styled, StyledText, Subscription, Window,
    anchored, canvas, deferred, div, prelude::FluentBuilder, px, relative,
};
use lsp_types::{CompletionItem, CompletionTextEdit};

const MAX_MENU_WIDTH: Pixels = px(320.);
const MAX_MENU_HEIGHT: Pixels = px(240.);
const POPOVER_GAP: Pixels = px(4.);

use crate::{
    ActiveTheme, IndexPath, Selectable, actions, h_flex,
    input::{
        self, InputState, RopeExt,
        popovers::{editor_popover, render_markdown},
    },
    label::Label,
    list::{List, ListDelegate, ListEvent, ListState},
};

struct ContextMenuDelegate {
    query: SharedString,
    menu: Entity<CompletionMenu>,
    items: Vec<Rc<CompletionItem>>,
    selected_ix: usize,
}

impl ContextMenuDelegate {
    fn set_items(&mut self, items: Vec<CompletionItem>) {
        self.items = items.into_iter().map(Rc::new).collect();
        self.selected_ix = 0;
    }

    fn selected_item(&self) -> Option<&Rc<CompletionItem>> {
        self.items.get(self.selected_ix)
    }
}

#[derive(IntoElement)]
struct CompletionMenuItem {
    ix: usize,
    item: Rc<CompletionItem>,
    children: Vec<AnyElement>,
    selected: bool,
    highlight_prefix: SharedString,
}

impl CompletionMenuItem {
    fn new(ix: usize, item: Rc<CompletionItem>) -> Self {
        Self {
            ix,
            item,
            children: vec![],
            selected: false,
            highlight_prefix: "".into(),
        }
    }

    fn highlight_prefix(mut self, s: impl Into<SharedString>) -> Self {
        self.highlight_prefix = s.into();
        self
    }
}
impl Selectable for CompletionMenuItem {
    fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    fn is_selected(&self) -> bool {
        self.selected
    }
}

impl ParentElement for CompletionMenuItem {
    fn extend(&mut self, elements: impl IntoIterator<Item = AnyElement>) {
        self.children.extend(elements);
    }
}
impl RenderOnce for CompletionMenuItem {
    fn render(self, _: &mut Window, cx: &mut App) -> impl IntoElement {
        let item = self.item;

        let deprecated = item.deprecated.unwrap_or(false);
        let matched_len = item
            .filter_text
            .as_ref()
            .map(|s| s.len())
            .unwrap_or(self.highlight_prefix.len());

        let highlights = vec![(
            0..matched_len,
            HighlightStyle {
                color: Some(cx.theme().blue),
                ..Default::default()
            },
        )];

        h_flex()
            .id(self.ix)
            .gap_2()
            .p_1()
            .text_xs()
            .line_height(relative(1.))
            .rounded_sm()
            .when(item.deprecated.unwrap_or(false), |this| this.line_through())
            .hover(|this| this.bg(cx.theme().accent.opacity(0.8)))
            .when(self.selected, |this| {
                this.bg(cx.theme().accent)
                    .text_color(cx.theme().accent_foreground)
            })
            .child(div().child(StyledText::new(item.label.clone()).with_highlights(highlights)))
            .when(item.detail.is_some(), |this| {
                this.child(
                    Label::new(item.detail.as_deref().unwrap_or("").to_string())
                        .text_color(cx.theme().muted_foreground)
                        .when(deprecated, |this| this.line_through())
                        .italic(),
                )
            })
            .children(self.children)
    }
}

impl EventEmitter<DismissEvent> for ContextMenuDelegate {}

impl ListDelegate for ContextMenuDelegate {
    type Item = CompletionMenuItem;

    fn items_count(&self, _: usize, _: &gpui::App) -> usize {
        self.items.len()
    }

    fn render_item(
        &mut self,
        ix: crate::IndexPath,
        _: &mut Window,
        _: &mut Context<ListState<Self>>,
    ) -> Option<Self::Item> {
        let item = self.items.get(ix.row)?;
        Some(CompletionMenuItem::new(ix.row, item.clone()).highlight_prefix(self.query.clone()))
    }

    fn set_selected_index(
        &mut self,
        ix: Option<crate::IndexPath>,
        _: &mut Window,
        cx: &mut Context<ListState<Self>>,
    ) {
        self.selected_ix = ix.map(|i| i.row).unwrap_or(0);
        cx.notify();
    }

    fn confirm(&mut self, _: bool, window: &mut Window, cx: &mut Context<ListState<Self>>) {
        let Some(item) = self.selected_item() else {
            return;
        };

        self.menu.update(cx, |this, cx| {
            this.select_item(&item, window, cx);
        });
    }
}

/// A context menu for code completions and code actions.
pub struct CompletionMenu {
    offset: usize,
    editor: Entity<InputState>,
    list: Entity<ListState<ContextMenuDelegate>>,
    open: bool,
    bounds: Bounds<Pixels>,

    /// The offset of the first character that triggered the completion.
    pub(crate) trigger_start_offset: Option<usize>,
    query: SharedString,
    _subscriptions: Vec<Subscription>,
}

impl CompletionMenu {
    /// Creates a new `CompletionMenu` with the given offset and completion items.
    ///
    /// NOTE: This element should not call from InputState::new, unless that will stack overflow.
    pub(crate) fn new(
        editor: Entity<InputState>,
        window: &mut Window,
        cx: &mut App,
    ) -> Entity<Self> {
        cx.new(|cx| {
            let view = cx.entity();
            let menu = ContextMenuDelegate {
                query: SharedString::default(),
                menu: view,
                items: vec![],
                selected_ix: 0,
            };

            let list = cx.new(|cx| ListState::new(menu, window, cx));

            let _subscriptions =
                vec![
                    cx.subscribe(&list, |this: &mut Self, _, ev: &ListEvent, cx| {
                        match ev {
                            ListEvent::Confirm(_) => {
                                this.hide(cx);
                            }
                            _ => {}
                        }
                        cx.notify();
                    }),
                ];

            Self {
                offset: 0,
                editor,
                list,
                open: false,
                trigger_start_offset: None,
                query: SharedString::default(),
                bounds: Bounds::default(),
                _subscriptions,
            }
        })
    }

    fn select_item(&mut self, item: &CompletionItem, window: &mut Window, cx: &mut Context<Self>) {
        let offset = self.offset;
        let item = item.clone();
        let mut range = self.trigger_start_offset.unwrap_or(self.offset)..self.offset;

        let editor = self.editor.clone();

        cx.spawn_in(window, async move |_, cx| {
            editor.update_in(cx, |editor, window, cx| {
                editor.completion_inserting = true;

                let mut new_text = item.label.clone();
                if let Some(text_edit) = item.text_edit.as_ref() {
                    match text_edit {
                        CompletionTextEdit::Edit(edit) => {
                            new_text = edit.new_text.clone();
                            range.start = editor.text.position_to_offset(&edit.range.start);
                            range.end = editor.text.position_to_offset(&edit.range.end);
                        }
                        CompletionTextEdit::InsertAndReplace(edit) => {
                            new_text = edit.new_text.clone();
                            range.start = editor.text.position_to_offset(&edit.replace.start);
                            range.end = editor.text.position_to_offset(&edit.replace.end);
                        }
                    }
                } else if let Some(insert_text) = item.insert_text.clone() {
                    new_text = insert_text;
                    range = offset..offset;
                }

                editor.replace_text_in_range_silent(
                    Some(editor.range_to_utf16(&range)),
                    &new_text,
                    window,
                    cx,
                );
                editor.completion_inserting = false;
                // FIXME: Input not get the focus
                editor.focus(window, cx);
            })
        })
        .detach();

        self.hide(cx);
    }

    pub(crate) fn handle_action(
        &mut self,
        action: Box<dyn Action>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if !self.open {
            return false;
        }

        cx.propagate();
        if action.partial_eq(&input::Enter { secondary: false }) {
            self.on_action_enter(window, cx);
        } else if action.partial_eq(&input::Escape) {
            self.on_action_escape(window, cx);
        } else if action.partial_eq(&input::MoveUp) {
            self.on_action_up(window, cx);
        } else if action.partial_eq(&input::MoveDown) {
            self.on_action_down(window, cx);
        } else {
            return false;
        }

        true
    }

    fn on_action_enter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.list.read(cx).delegate().selected_item().cloned() else {
            return;
        };
        self.select_item(&item, window, cx);
    }

    fn on_action_escape(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.hide(cx);
    }

    fn on_action_up(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list.update(cx, |this, cx| {
            this.on_action_select_prev(&actions::SelectUp, window, cx)
        });
    }

    fn on_action_down(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list.update(cx, |this, cx| {
            this.on_action_select_next(&actions::SelectDown, window, cx)
        });
    }

    pub(crate) fn is_open(&self) -> bool {
        self.open
    }

    /// Hide the completion menu and reset the trigger start offset.
    pub(crate) fn hide(&mut self, cx: &mut Context<Self>) {
        self.open = false;
        self.trigger_start_offset = None;
        cx.notify();
    }

    /// Sets the trigger start offset if it is not already set.
    pub(crate) fn update_query(&mut self, start_offset: usize, query: impl Into<SharedString>) {
        if self.trigger_start_offset.is_none() {
            self.trigger_start_offset = Some(start_offset);
        }
        self.query = query.into();
    }

    pub(crate) fn show(
        &mut self,
        offset: usize,
        items: impl Into<Vec<CompletionItem>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let items = items.into();
        self.offset = offset;
        self.open = true;
        self.list.update(cx, |this, cx| {
            let longest_ix = items
                .iter()
                .enumerate()
                .max_by_key(|(_, item)| {
                    item.label.len() + item.detail.as_ref().map(|d| d.len()).unwrap_or(0)
                })
                .map(|(ix, _)| ix)
                .unwrap_or(0);

            this.delegate_mut().query = self.query.clone();
            this.delegate_mut().set_items(items);
            this.set_selected_index(Some(IndexPath::new(0)), window, cx);
            this.set_item_to_measure_index(IndexPath::new(longest_ix), window, cx);
        });

        cx.notify();
    }

    fn caret_line(&self, cx: &App) -> Option<Bounds<Pixels>> {
        let editor = self.editor.read(cx);
        let layout = editor.last_layout.as_ref()?;
        let mut bounds = layout.cursor_bounds?;
        // The caret bounds already include horizontal scrolling, as when the editor paints it.
        bounds.origin.y += editor.scroll_handle.offset().y;
        bounds.origin.y -= (layout.line_height - bounds.size.height) / 2.;
        bounds.size.height = layout.line_height;
        Some(bounds)
    }
}

struct CompletionPlacement {
    anchor: Corner,
    position: Point<Pixels>,
    max_width: Pixels,
    max_height: Pixels,
}

fn completion_placement(
    caret: Bounds<Pixels>,
    viewport: Size<Pixels>,
    preferred_height: Pixels,
) -> CompletionPlacement {
    let bottom = caret.bottom() + POPOVER_GAP;
    let top = caret.top() - POPOVER_GAP;
    let room_below = viewport.height - bottom - POPOVER_GAP;
    let room_above = top - POPOVER_GAP;
    let (anchor, y, available) = if room_below < preferred_height && room_above > room_below {
        (Corner::BottomLeft, top, room_above)
    } else {
        (Corner::TopLeft, bottom, room_below)
    };
    CompletionPlacement {
        anchor,
        position: Point::new((caret.left() - POPOVER_GAP).max(POPOVER_GAP), y),
        max_width: (viewport.width - 2. * POPOVER_GAP).clamp(px(0.), MAX_MENU_WIDTH),
        max_height: available.max(px(0.)),
    }
}

impl Render for CompletionMenu {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.open {
            return Empty.into_any_element();
        }

        if self.list.read(cx).delegate().items.is_empty() {
            self.open = false;
            return Empty.into_any_element();
        }

        let view = cx.entity();

        let Some(caret) = self.caret_line(cx) else {
            return Empty.into_any_element();
        };

        let selected_documentation = self
            .list
            .read(cx)
            .delegate()
            .selected_item()
            .and_then(|item| item.documentation.clone());

        let viewport = window.viewport_size();
        let menu_padding = window.rem_size() * 0.5 + px(2.);
        let preferred_height = (window.rem_size()
            * (self.list.read(cx).delegate().items.len() as f32 * 1.25))
            .min(MAX_MENU_HEIGHT)
            + menu_padding;
        let placement = completion_placement(caret, viewport, preferred_height);
        let list_height = (placement.max_height - menu_padding).min(MAX_MENU_HEIGHT);
        if list_height <= px(0.) || placement.max_width <= px(0.) {
            return Empty.into_any_element();
        }
        let vertical_layout =
            placement.position.x + 2. * (MAX_MENU_WIDTH + POPOVER_GAP) > viewport.width;

        deferred(
            anchored()
                .snap_to_window_with_margin(POPOVER_GAP)
                .anchor(placement.anchor)
                .position(placement.position)
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(POPOVER_GAP)
                        .items_start()
                        .when(vertical_layout, |this| this.flex_col())
                        .child(
                            editor_popover("completion-menu", cx)
                                .max_w(placement.max_width)
                                .min_w(px(120.).min(placement.max_width))
                                .child(List::new(&self.list).max_h(list_height))
                                .child(
                                    canvas(
                                        move |bounds, _, cx| {
                                            view.update(cx, |r, _| r.bounds = bounds)
                                        },
                                        |_, _, _, _| {},
                                    )
                                    .absolute()
                                    .size_full(),
                                ),
                        )
                        .when_some(selected_documentation, |this, documentation| {
                            let mut doc = match documentation {
                                lsp_types::Documentation::String(s) => s.clone(),
                                lsp_types::Documentation::MarkupContent(mc) => mc.value.clone(),
                            };
                            if vertical_layout {
                                doc = doc.split("\n").next().unwrap_or_default().to_string();
                            }

                            this.child(
                                div().child(
                                    editor_popover("completion-menu", cx)
                                        .max_w(placement.max_width)
                                        .max_h(placement.max_height)
                                        .overflow_hidden()
                                        .px_2()
                                        .child(render_markdown("doc", doc, window, cx)),
                                ),
                            )
                        })
                        .on_mouse_down_out(cx.listener(|this, _, _, cx| {
                            this.hide(cx);
                        })),
                ),
        )
        .into_any_element()
    }
}

#[cfg(test)]
mod placement_tests {
    use super::*;
    use gpui::{point, size};

    fn caret(x: f32, top: f32) -> Bounds<Pixels> {
        Bounds::new(point(px(x), px(top)), size(px(1.), px(20.)))
    }

    #[test]
    fn completion_uses_the_space_below_and_flips_to_avoid_the_caret() {
        let viewport = size(px(800.), px(500.));
        for (top, corner, expected_y) in [
            (100., Corner::TopLeft, 124.),
            (465., Corner::BottomLeft, 461.),
        ] {
            let placement = completion_placement(caret(770., top), viewport, px(160.));
            assert_eq!(placement.anchor, corner);
            assert_eq!(placement.position.y, px(expected_y));
            assert!(placement.position.x <= px(770.));
        }
    }

    #[test]
    fn completion_limits_its_scroll_area_in_a_short_window() {
        let placement = completion_placement(caret(25., 40.), size(px(200.), px(150.)), px(240.));
        assert_eq!(placement.anchor, Corner::TopLeft);
        assert_eq!(placement.max_height, px(82.));
        assert_eq!(placement.max_width, px(192.));
    }
}
