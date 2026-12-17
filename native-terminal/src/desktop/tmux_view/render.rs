//! A tmux tab laid out as the web interface's tmux workspace: the windows and pane actions over the panes, the session picker,
//! and the connection's progress or failure in the middle of the tab.
use crate::i18n::{message, tr};
use super::{DetachRequested, MISSING_RESUME, Split, TmuxView};
use crate::ui;
use gpui::{prelude::*, *};
use gpui_component::{
    ActiveTheme, Disableable, Sizable,
    button::{Button, ButtonVariant, ButtonVariants},
    input::{Input, InputState},
    menu::ContextMenuExt,
    tooltip::Tooltip,
};

/// A small button of the web interface (`size="sm"`): an optional icon before its label.
fn small(id: impl Into<ElementId>, icon: Option<&str>, label: impl Into<SharedString>) -> Button {
    Button::new(id).small().h(rems(1.75)).px(rems(0.625)).child(
        div()
            .flex()
            .items_center()
            .gap(rems(0.25))
            .text_size(rems(0.8))
            .line_height(relative(1.))
            .font_weight(FontWeight::MEDIUM)
            .children(icon.map(|name| ui::icon(name).size(rems(0.875))))
            .child(label.into()),
    )
}

/// A ghost button that is its icon alone, at the web interface's `icon-sm` size.
fn icon_small(id: impl Into<ElementId>, icon: &str, tooltip: &'static str) -> Button {
    Button::new(id)
        .ghost()
        .small()
        .size(rems(1.75))
        .icon(ui::icon(icon).size(rems(1.)))
        .tooltip(tooltip)
}

/// A loader that turns while something is under way.
pub(crate) fn spinner(id: impl Into<ElementId>, size: f32) -> impl IntoElement {
    ui::icon("loader-circle").size(rems(size)).with_animation(
        id,
        Animation::new(std::time::Duration::from_secs_f64(0.8)).repeat(),
        |icon, delta| icon.transform(Transformation::rotate(percentage(delta))),
    )
}

impl TmuxView {
    /// The attached session's name, once tmux has described it.
    pub fn session_name(&self) -> Option<&str> {
        self.snapshot.as_ref().map(|s| s.session_name.as_str())
    }

    /// The saved host this view shows.
    pub fn host_id(&self) -> Option<&str> {
        self.host_id.as_deref()
    }

    /// Still connecting: there is neither a session to choose nor one attached.
    pub fn connecting(&self) -> bool {
        !self.ended && self.sessions.is_none() && self.snapshot.is_none()
    }

    /// Whether tmux has described an attached session whose window can be ended.
    pub fn attached(&self) -> bool {
        !self.ended && self.active().is_some()
    }

    /// What the tab shows below the panes until it is dismissed: what the connection did not take, which also goes by itself once the
    /// server is heard, or what tmux refused.
    pub(super) fn error(&self) -> Option<&str> {
        self.health.warning().filter(|_| !self.ended).or_else(|| self.refusal())
    }

    /// The message tmux gave after the session was attached.
    pub(super) fn refusal(&self) -> Option<&str> {
        let snapshot = self.snapshot.as_ref().filter(|_| !self.ended)?;
        (!self.status.is_empty() && self.status != snapshot.session_name).then_some(self.status.as_str())
    }

    /// Opens the search of the pane the keyboard is in.
    pub fn find(&self, window: &mut Window, cx: &mut App) {
        if let Some(terminal) = self.active_terminal() {
            terminal.update(cx, |view, cx| view.open_search(window, cx));
        }
    }

    /// Leaves the session, as the status bar's Detach does.
    pub fn request_detach(&mut self, cx: &mut Context<Self>) {
        cx.emit(DetachRequested);
    }

    fn layout_change(&mut self, split: Option<Split>, window: &mut Window, cx: &mut Context<Self>) {
        if self.layout_from_pane.is_some() {
            return;
        }
        let Some(active) = self.active() else { return };
        if !self
            .snapshot
            .as_ref()
            .is_some_and(|s| s.can_extend_layout(active, split.is_some()))
        {
            self.status = tr("The tmux layout is at its supported capacity.").into();
            cx.notify();
            return;
        }
        let pane = self.location.pane(active).to_owned();
        let result = self.port.borrow_mut().command(|c| match split {
            Some(direction) => c.split_pane(&pane, direction),
            None => c.new_window(),
        });
        match result {
            Ok(()) => {
                self.layout_from_pane = Some(pane);
                if split.is_some() {
                    self.focus_on_attach = true;
                }
                self.focus.focus(window);
            }
            Err(reason) => self.status = reason,
        }
        cx.notify();
    }

    /// The windows of the session, a new window, and what the chosen pane can do.
    fn toolbar(&self, cx: &mut Context<Self>) -> Option<Div> {
        let model = self.snapshot.as_ref()?;
        let theme = cx.theme();
        let mut windows = div()
            .id("tmux-windows")
            .flex()
            .items_center()
            .gap(rems(0.2))
            .min_w_0()
            .overflow_x_scroll();
        let session = self.layout_target();
        for w in &model.windows {
            let id = w.id.clone();
            let window_id = id.clone();
            let group = SharedString::from(format!("tmux-window-tab-{id}"));
            let name = SharedString::from(w.name.clone());
            let chosen = self.active().is_some_and(|active| active.id == id);
            let transparent = gpui::transparent_black();
            let focus = theme.ring;
            let foreground = if chosen { theme.accent_foreground } else { theme.foreground };
            let hover = if chosen {
                theme.accent.blend(theme.foreground.opacity(0.08))
            } else {
                theme.accent
            };
            // The × sits right after the name and lights up on its own, as a workspace tab's does.
            let close_hover = hover.blend(theme.foreground.opacity(0.12));
            let select = div()
                .id("select")
                .focusable()
                .tab_index(0)
                .flex()
                .flex_shrink()
                .min_w_0()
                .h_full()
                .items_center()
                .gap(rems(0.25))
                .pl(rems(0.5))
                .pr(rems(0.25))
                .overflow_hidden()
                .rounded(theme.radius)
                .border_1()
                .border_color(transparent)
                .focus(move |tab| tab.border_color(focus))
                .cursor_pointer()
                .text_size(rems(0.8))
                .font_weight(FontWeight::MEDIUM)
                .text_color(foreground)
                .tooltip({
                    let name = name.clone();
                    move |window, cx| Tooltip::new(name.clone()).build(window, cx)
                })
                .child(div().flex_none().text_color(theme.muted_foreground).child(w.index.to_string()))
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_normal()
                        .line_clamp(1)
                        .text_ellipsis()
                        .child(name),
                )
                .on_mouse_down(MouseButton::Left, |_, window, _| window.prevent_default())
                .on_click(cx.listener(move |this, _, window, cx| {
                    if this.port.borrow_mut().command(|c| c.select_window(&id)).is_ok() {
                        this.focus.focus(window);
                        this.focus_window = Some(id.clone());
                        this.location.switch_window(&id);
                        this.sync_panes(cx);
                        #[cfg(feature = "owned-core")]
                        this.remember_workspace(false, cx);
                        cx.notify();
                    }
                }));
            let close = div()
                .id("terminate-window")
                .flex()
                .flex_none()
                .items_center()
                .justify_center()
                .size(rems(1.25))
                .mr(rems(0.25))
                .rounded(theme.radius)
                .border_1()
                .border_color(transparent)
                .opacity(0.)
                .group_hover(group.clone(), |close| close.opacity(1.))
                .child(ui::icon("close").size(rems(0.75)).text_color(foreground))
                .when(!self.ending, |close| {
                    close.focusable()
                        .tab_index(0)
                        .focus(move |close| close.border_color(focus).opacity(1.))
                        .hover(move |close| close.bg(close_hover))
                        .cursor_pointer()
                        .tooltip(|window, cx| Tooltip::new(tr("Terminate window…")).build(window, cx))
                        .on_mouse_down(MouseButton::Left, |_, window, _| window.prevent_default())
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.request_end_window(&window_id, window, cx);
                        }))
                });
            let tab = div()
                .group(group.clone())
                .flex()
                .flex_none()
                .items_center()
                .max_w(rems(12.))
                .h(rems(1.75))
                .rounded(theme.radius)
                .when(chosen, |tab| tab.bg(theme.accent))
                .hover(|tab| tab.bg(hover))
                .child(select)
                .child(close);
            let wrapper = div().id(group).flex_none();
            windows = windows.child(if let Some(session) = session.clone() {
                let view = cx.weak_entity();
                let id = w.id.clone();
                wrapper.child(tab.context_menu(move |menu, window, cx| {
                    Self::window_menu(menu, &view, &session, &id, window, cx)
                }))
            } else {
                wrapper.child(tab)
            });
        }
        let selected = self.active().is_some();
        let pane_actions = div()
            .flex()
            .flex_none()
            .items_center()
            .gap(rems(0.25))
            .ml_auto()
            .pl(rems(0.4))
            .border_l_1()
            .border_color(theme.border)
            .child(
                icon_small("split-horizontal", "columns-2", tr("Split pane side by side"))
                    .disabled(!selected)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.layout_change(Some(Split::Horizontal), window, cx)
                    })),
            )
            .child(
                icon_small("split-vertical", "rows-2", tr("Split pane top and bottom"))
                    .disabled(!selected)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.layout_change(Some(Split::Vertical), window, cx)
                    })),
            )
            .child(
                icon_small("find-pane", "search", tr("Find in pane"))
                    .on_click(cx.listener(|this, _, window, cx| this.find(window, cx))),
            );
        Some(
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(rems(0.25))
                .min_h(rems(2.53))
                .px(rems(0.53))
                .py(rems(0.27))
                .border_b_1()
                .border_color(theme.border)
                .bg(theme.group_box)
                .child(windows)
                .child(
                    icon_small("new-window", "plus", tr("New window"))
                        .on_click(cx.listener(|this, _, window, cx| this.layout_change(None, window, cx))),
                )
                .child(pane_actions),
        )
    }

    /// The sessions on the host to attach to, and a new one to create.
    fn picker(&self, sessions: &[crate::backend::TmuxSession], name_input: &Entity<InputState>, cx: &mut Context<Self>) -> Stateful<Div> {
        let theme = cx.theme();
        let mut list = div().flex().flex_col().my(rems(0.8));
        #[cfg(feature = "owned-core")]
        let last = self.remembered.as_ref().and_then(|saved| {
            sessions.iter().position(|row| saved.session.matches(&row.id, &row.created, &row.server))
                .map(|index| (index, saved))
        });
        for (i, row) in sessions.iter().enumerate() {
            let actions = div().flex().flex_none().flex_wrap().items_center().gap(rems(0.4));
            #[cfg(feature = "owned-core")]
            let actions = actions.when_some(last.filter(|(index, _)| *index == i), |actions, (_, saved)| {
                let (session, saved) = (row.clone(), saved.clone());
                actions.child(
                    small("resume-tmux", Some("rotate-cw"), tr("Resume last pane"))
                        .with_variant(ButtonVariant::Secondary)
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.choose_remembered(session.clone(), &saved, window, cx)
                        })),
                )
            });
            let choice = row.clone();
            list = list.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(rems(0.53))
                    .min_h(rems(3.07))
                    .py(rems(0.53))
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .flex_1()
                            .min_w(rems(6.))
                            .text_color(theme.foreground)
                            .child(row.name.clone())
                            .when(row.destroy_unattached, |name| {
                                name.child(
                                    div()
                                        .mt(rems(0.13))
                                        .text_size(rems(0.75))
                                        .text_color(theme.muted_foreground)
                                        .child(tr("May end when the last client detaches")),
                                )
                            }),
                    )
                    .child(
                        actions.child(small(("tmux-session", i), None, tr("Attach"))
                            .outline()
                            .tooltip(SharedString::from(message("Attach to {0}", &[&row.name])))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.choose(Some(choice.clone()), window, cx)
                            }))),
                    ),
            );
        }
        #[cfg(feature = "owned-core")]
        let resume: Option<AnyElement> = (self.remembered.is_some() && last.is_none()).then(|| {
            div().child(tr("Your last tmux session is no longer available.")).into_any_element()
        });
        #[cfg(not(feature = "owned-core"))]
        let resume: Option<AnyElement> = None;
        div()
            .id("tmux-picker")
            .w_full()
            .max_w(rems(30.67))
            .flex_1()
            .mx_auto()
            .px(rems(1.07))
            .py(rems(1.87))
            .overflow_y_scroll()
            .text_size(rems(0.87))
            .text_color(theme.muted_foreground)
            .child(
                div()
                    .mb(rems(0.8))
                    .text_size(rems(1.27))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme.foreground)
                    .child(tr("Choose a tmux session")),
            )
            .children(resume)
            .when(!matches!(self.status.as_str(), "Choose a remote session." | "No remote sessions."), |picker| {
                picker.child(div().text_color(theme.danger).child(self.status.clone()))
            })
            .map(|picker| {
                if sessions.is_empty() {
                    picker.child(div().my(rems(0.8)).child(tr("No running tmux sessions on this host.")))
                } else {
                    picker.child(list)
                }
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.33))
                    .mt(rems(1.33))
                    .child(
                        div()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.foreground)
                            .child(tr("New session name")),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(rems(0.4))
                            .child(
                                div().flex_1().min_w_0().child(
                                    gpui::Styled::h(ui::field_size(Input::new(name_input)), rems(2.)),
                                ),
                            )
                            .child(
                                ui::button("new-tmux", Some("plus"), tr("Create session"))
                                    .h(rems(1.87))
                                    .flex_none()
                                    .primary()
                                    .on_click(cx.listener(|this, _, window, cx| this.choose(None, window, cx))),
                            ),
                    )
                    .children(self.name_error.map(|error| div().text_color(theme.danger).child(error))),
            )
    }

    fn error_bar(error: impl Into<SharedString>, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        div()
            .flex()
            .flex_none()
            .items_center()
            .justify_between()
            .gap(rems(0.53))
            .px(rems(0.8))
            .py(rems(0.33))
            .border_t_1()
            .border_color(theme.border)
            .text_size(rems(0.8))
            .text_color(theme.danger)
            .child(div().min_w_0().child(error.into()))
            .child(
                Button::new("dismiss-tmux-error")
                    .ghost()
                    .xsmall()
                    .size(rems(1.5))
                    .icon(ui::icon("close").size(rems(0.75)))
                    .tooltip(tr("Dismiss error"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.resume_unavailable = false;
                        this.health.dismiss();
                        if let Some(name) = this.session_name().map(str::to_owned) {
                            this.status = name;
                        }
                        cx.notify();
                    })),
            )
    }

    /// What the tab shows while it connects, or after the connection ended.
    fn connection_message(&self, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let mut message = div()
            .flex()
            .flex_1()
            .flex_col()
            .items_center()
            .justify_center()
            .gap(rems(0.67))
            .min_h_0()
            .p(rems(1.))
            .text_color(theme.muted_foreground)
            .when(!self.ended || self.retry.is_some(), |m| m.child(spinner("tmux-connecting", 1.25)))
            .child(
                div()
                    .font_weight(FontWeight::BOLD)
                    .text_center()
                    .child(if self.asking() { tr("Authentication required").into() } else { self.status.clone() }),
            );
        let waiting = self.retry.is_some();
        let retrying = self.recovery.retrying();
        if (self.host.is_some() && self.ended) || retrying {
            message = message.child(div().flex().flex_wrap().gap(rems(0.4))
                .when(self.ended, |actions| {
                    actions.child(
                        small("tmux-retry", Some("rotate-cw"), if waiting { tr("Retry now") } else { tr("Reconnect") })
                            .primary()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.focus.focus(window);
                                this.restart(false, false, cx);
                            })),
                    )
                })
                .when(self.ended && !waiting, |actions| {
                    actions.child(
                        small("tmux-choose-again", None, tr("Choose a session"))
                            .outline()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.focus.focus(window);
                                this.restart(false, true, cx);
                            })),
                    )
                })
                .when(retrying, |actions| {
                    actions.child(
                        small("tmux-stop-retry", None, tr("Stop retrying"))
                            .outline()
                            .on_click(cx.listener(|this, _, _, cx| this.stop_retrying(cx))),
                    )
                }));
        }
        message
    }

    /// The panes of the window on screen, where tmux placed them.
    fn viewport(&self, cx: &mut Context<Self>) -> Option<Div> {
        use gpui_component::menu::ContextMenuExt;

        let active = self.active()?;
        let theme = cx.theme();
        let style = crate::settings::terminal_style(cx);
        let font_size = style.font_size;
        let mut area = div()
            .relative()
            .flex_1()
            .min_h_0()
            .mx(rems(0.8))
            .my(rems(0.53))
            .overflow_hidden()
            .bg(ui::mix(rgb(style.text).into(), rgb(style.background).into(), 0.22));
        if self.host.is_some() {
            let entity = cx.weak_entity();
            area = area.child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, cx| {
                        let cols = ((f32::from(bounds.size.width)
                            / crate::paint::cell_advance(window, font_size))
                        .floor() as u16)
                            .clamp(1, 1000);
                        let rows = ((f32::from(bounds.size.height) / (font_size * 1.35)).floor()
                            as u16)
                            .clamp(1, 500);
                        if bounds.size.width > px(0.) && bounds.size.height > px(0.) {
                            let entity = entity.clone();
                            cx.defer(move |cx| {
                                let _ = entity.update(cx, |this, _| {
                                    if !this.ended
                                        && this.viewport != Some((cols, rows))
                                        && this
                                            .port
                                            .borrow_mut()
                                            .command(|c| c.resize(cols, rows))
                                            .is_ok()
                                    {
                                        this.viewport = Some((cols, rows));
                                    }
                                });
                            });
                        }
                    },
                )
                .absolute()
                .size_full(),
            );
        }
        let selected = ui::mix(theme.primary, rgb(style.text).into(), 0.64);
        for pane in active.panes.iter().filter(|p| p.visible) {
            let Some(view) = self.panes.get(&pane.id) else {
                continue;
            };
            let x = |n: u16| relative(f32::from(n) / f32::from(active.width));
            let y = |n: u16| relative(f32::from(n) / f32::from(active.height));
            let id = pane.id.clone();
            let target = self.pane_target(&active.id, &id);
            let entity = cx.weak_entity();

            let contents = if let Some(reason) = &view.error {
                let target = id.clone();
                div()
                    .size_full()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_center()
                    .gap(rems(0.4))
                    .text_size(rems(0.8))
                    .child(message("Unable to load pane: {0}", &[&reason]))
                    .child(
                        small(
                            SharedString::from(format!("reload-{id}")),
                            Some("rotate-cw"),
                            tr("Reload pane"),
                        )
                        .outline()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.request_capture(&target);
                            cx.notify();
                        })),
                    )
                    .into_any_element()
            } else {
                view.terminal.clone().into_any_element()
            };
            let chosen = pane.id == self.location.pane(active)
                && active.panes.iter().filter(|p| p.visible).count() > 1;
            area = area.child(
                div()
                    .id(SharedString::from(format!("tmux-pane-{id}")))
                    .absolute()
                    .left(x(pane.left))
                    .top(y(pane.top))
                    .w(x(pane.width))
                    .h(y(pane.height))
                    .overflow_hidden()
                    .bg(theme.background)
                    .child(
                        div()
                            .size_full()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    if this
                                        .active()
                                        .is_some_and(|active| active.active_pane_id != id)
                                    {
                                        this.command(|c| c.select_pane(&id));
                                    }
                                    this.location.switch_pane(&id);
                                    #[cfg(feature = "owned-core")]
                                    this.remember_workspace(false, cx);
                                    cx.notify();
                                }),
                            )
                            .child(contents)
                            .when(chosen, |pane| {
                                pane.child(
                                    div().absolute().inset_0().border_1().border_color(selected),
                                )
                            })
                            .context_menu(move |menu, _, cx| {
                                if let Some(target) = &target {
                                    Self::captured_pane_menu(menu, &entity, target, cx)
                                } else {
                                    menu
                                }
                            }),
                    ),
            );
        }
        let dead = active.panes.iter().filter(|p| p.visible && p.dead);
        let mut actions = div()
            .id("exited-tmux-panes")
            .flex()
            .flex_none()
            .items_center()
            .gap(rems(0.7))
            .px(rems(0.8))
            .pb(rems(0.3))
            .overflow_x_scroll();
        let mut has_actions = false;
        for pane in dead {
            let Some(target) = self.pane_target(&active.id, &pane.id) else {
                continue;
            };
            has_actions = true;
            let close = target.clone();
            actions = actions.child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(rems(0.35))
                    .text_size(rems(0.8))
                    .text_color(theme.muted_foreground)
                    .child(message("Pane {0} exited", &[&pane.id]))
                    .child(
                        small(
                            SharedString::from(format!("restart-exited-pane-{}", pane.id)),
                            None,
                            tr("Restart"),
                        )
                        .ghost()
                        .disabled(self.ending)
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                this.pane_action(
                                    &target,
                                    super::pane_actions::PaneAction::Restart,
                                    window,
                                    cx,
                                );
                            },
                        )),
                    )
                    .child(
                        small(
                            SharedString::from(format!("close-exited-pane-{}", pane.id)),
                            None,
                            tr("Close…"),
                        )
                        .ghost()
                        .disabled(self.ending)
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                this.pane_action(
                                    &close,
                                    super::pane_actions::PaneAction::Close,
                                    window,
                                    cx,
                                );
                            },
                        )),
                    ),
            );
        }
        Some(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .bg(rgb(style.background))
                .child(area)
                .when(has_actions, |viewport| viewport.child(actions.bg(theme.background))),
        )
    }
}

impl Render for TmuxView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.ended && self.pane_focused(window, cx) {
            self.focus.focus(window);
        }
        if !self.ended
            && let Some(active) = self.active()
        {
            let current = self.location.pane(active).to_owned();
            let requested_window = self.focus_window.as_deref() == Some(active.id.as_str());
            let layout_changed = self
                .layout_from_pane
                .as_ref()
                .is_some_and(|pane| pane != &current);
            if layout_changed {
                self.layout_from_pane = None;
            }
            if requested_window {
                self.focus_window = None;
            }
            let owns_focus = self.focus.is_focused(window);
            let previous = self
                .rendered_pane
                .as_ref()
                .map(|(id, pane)| (id.as_str(), pane.read(cx).is_focused(window)));
            let requested =
                std::mem::take(&mut self.focus_on_attach) || requested_window || layout_changed;
            if super::should_focus_pane(&current, previous, requested, owns_focus) {
                self.focus(window, cx);
            }
            self.rendered_pane = self
                .panes
                .get(&current)
                .map(|pane| (current, pane.terminal.clone()));
        }
        let root = div()
            .size_full()
            .flex()
            .flex_col()
            .bg(cx.theme().background)
            .track_focus(&self.focus);
        if self.ended {
            return root.child(self.connection_message(cx));
        }
        if let Some(sessions) = self.sessions.clone() {
            let name_input = self.name_input(window, cx);
            return root.child(self.picker(&sessions, &name_input, cx)).when(self.resume_unavailable, |root| {
                root.child(Self::error_bar(tr(MISSING_RESUME), cx))
            });
        }
        if self.snapshot.is_none() {
            return root.child(self.connection_message(cx));
        }
        let error = self.error().map(str::to_owned);
        root.children(self.toolbar(cx))
            .children(self.rename_editor(cx))
            .children(self.viewport(cx))
            .when_some(error, |root, error| root.child(Self::error_bar(error, cx)))
    }
}
