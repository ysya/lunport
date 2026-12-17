use crate::i18n::tr;
use super::*;
use gpui::{Entity, Focusable, Subscription};
use gpui_component::input::{Input, InputEvent, InputState};
use lunport_terminal_replay::SearchMatch;

pub(super) struct Search {
    field: Entity<InputState>,
    pub(super) focus: FocusHandle,
    query: String,
    hits: Vec<SearchMatch>,
    current: usize,
    dirty: bool,
    refresh: Option<gpui::Task<()>>,
    _subscription: Subscription,
}

impl TerminalView {
    pub fn open_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.search.is_none() {
            let field = cx.new(|cx| crate::i18n::input("Find in terminal", window, cx));
            let subscription = cx.subscribe(&field, |view, field, event: &InputEvent, cx| {
                match event {
                    InputEvent::Change => {
                        if let Some(search) = &mut view.search {
                            search.query = field.read(cx).value().to_string();
                            search.current = 0;
                            search.hits.clear();
                            search.dirty = true;
                            view.refresh_search(true);
                        }
                    }
                    InputEvent::PressEnter { .. } => view.step_match(false),
                    _ => return,
                }
                cx.notify();
            });
            self.search = Some(Search {
                focus: field.focus_handle(cx),
                field,
                query: String::new(),
                hits: Vec::new(),
                current: 0,
                dirty: false,
                refresh: None,
                _subscription: subscription,
            });
        }
        self.search.as_ref().unwrap().focus.focus(window);
        cx.notify();
    }

    fn close_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.search = None;
        self.focus.focus(window);
        cx.notify();
    }

    pub(super) fn schedule_search(&mut self, cx: &mut Context<Self>) {
        let Some(search) = self.search.as_mut().filter(|s| !s.query.is_empty()) else {
            return;
        };
        search.dirty = true;
        if search.refresh.is_none() {
            // Coalesce output bursts so scrolling terminals do not rescan retained cells every frame.
            search.refresh = Some(cx.spawn(async |view, cx| {
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(120))
                    .await;
                let _ = view.update(cx, |view, cx| {
                    if let Some(search) = &mut view.search {
                        search.refresh = None;
                    }
                    view.refresh_search(false);
                    cx.notify();
                });
            }));
        }
    }

    fn refresh_search(&mut self, reveal: bool) {
        let Some(search) = &mut self.search else {
            return;
        };
        if search.dirty {
            let previous = search.hits.get(search.current).copied();
            search.hits = self.screen.search(&search.query);
            search.current = previous
                .and_then(|old| search.hits.iter().position(|&v| v == old))
                .unwrap_or_else(|| search.current.min(search.hits.len().saturating_sub(1)));
            search.dirty = false;
        }
        if reveal && let Some(hit) = search.hits.get(search.current) {
            self.screen.reveal_match(*hit);
        }
    }

    fn step_match(&mut self, previous: bool) {
        self.refresh_search(false);
        let Some(search) = &mut self.search else {
            return;
        };
        let count = search.hits.len();
        if count == 0 {
            return;
        }
        search.current = if previous {
            (search.current + count - 1) % count
        } else {
            (search.current + 1) % count
        };
        self.screen.reveal_match(search.hits[search.current]);
    }

    pub(super) fn match_range(&self) -> Option<Range<(u16, u16)>> {
        let search = self.search.as_ref()?;
        self.screen.visible_match(*search.hits.get(search.current)?)
    }

    pub(crate) fn search_status(&self) -> Option<(usize, usize)> {
        let search = self.search.as_ref()?;
        Some((
            search.current + usize::from(!search.hits.is_empty()),
            search.hits.len(),
        ))
    }

    pub(super) fn search_bar(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let search = self.search.as_ref()?;
        let colors = crate::settings::palette(cx);
        let (index, count) = self.search_status()?;
        let label = if count == 0 {
            tr("0 matches").to_string()
        } else {
            format!("{index} / {count}")
        };
        let mut controls = div()
            .absolute()
            .top_0()
            .right_0()
            .max_w_full()
            .flex()
            .items_center()
            .key_context("TerminalSearch")
            .gap_1()
            .p_1()
            .bg(rgb(colors.surface))
            .text_color(rgb(colors.text))
            .on_action(
                cx.listener(|view, _: &gpui_component::input::Escape, window, cx| {
                    view.close_search(window, cx)
                }),
            )
            .on_action(cx.listener(|view, _: &PreviousMatch, _, cx| {
                view.step_match(true);
                cx.notify()
            }))
            .child(div().w(px(140.)).min_w_0().child(Input::new(&search.field)))
            .child(div().text_xs().child(label));
        for (label, previous) in [(tr("Previous"), true), (tr("Next"), false)] {
            controls = controls.child(
                div()
                    .id(label)
                    .cursor_pointer()
                    .px_1()
                    .hover(|d| d.bg(rgb(colors.hover)))
                    .child(label)
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.step_match(previous);
                        if let Some(search) = &view.search {
                            search.focus.focus(window);
                        }
                        cx.notify();
                    })),
            );
        }
        Some(
            controls.child(
                div()
                    .id("close-search")
                    .cursor_pointer()
                    .px_1()
                    .hover(|d| d.bg(rgb(colors.hover)))
                    .child(tr("Close"))
                    .on_click(cx.listener(|view, _, window, cx| view.close_search(window, cx))),
            ),
        )
    }
}
