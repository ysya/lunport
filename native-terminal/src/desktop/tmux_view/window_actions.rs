//! Menus and the rename editor for the attached tmux session and its windows.
use crate::i18n::tr;
use super::{Port, Snapshot, TmuxView};
use gpui::{prelude::*, *};
use gpui_component::{
    ActiveTheme, Sizable,
    button::{Button, ButtonVariants},
    input::{Escape, Input, InputEvent, InputState, SelectAll},
    menu::{PopupMenu, PopupMenuItem},
};
use std::{
    cell::RefCell,
    rc::{Rc, Weak},
};

#[derive(Clone)]
pub(super) struct SessionTarget {
    port: Weak<RefCell<Port>>,
    id: String,
    created: String,
    server: String,
}

impl SessionTarget {
    pub(super) fn same_port(&self, view: &TmuxView) -> bool {
        self.port.as_ptr() == Rc::as_ptr(&view.port)
    }

    pub(super) fn current<'a>(&self, view: &'a TmuxView) -> Option<&'a Snapshot> {
        let snapshot = view.snapshot.as_ref()?;
        let port = view.port.borrow();
        (!view.ended
            && !port.awaiting_approval
            && self.same_port(view)
            && self.id == snapshot.session_id
            && self.created == snapshot.session_created
            && self.server == snapshot.server
            && (port.session.is_none()
                || port.control.attached_session() == Some(self.id.as_str())))
        .then_some(snapshot)
    }
}

#[derive(Clone)]
enum Target {
    Session,
    Window(String),
}

impl Target {
    fn name<'a>(&self, model: &'a Snapshot) -> Option<&'a str> {
        match self {
            Self::Session => Some(&model.session_name),
            Self::Window(id) => model
                .windows
                .iter()
                .find(|window| &window.id == id)
                .map(|window| window.name.as_str()),
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::Session => tr("Rename session"),
            Self::Window(_) => tr("Rename window"),
        }
    }
}

pub(super) struct Rename {
    session: SessionTarget,
    target: Target,
    input: Entity<InputState>,
    error: Option<String>,
    _events: Subscription,
}

#[derive(Clone)]
enum Action {
    Rename(Target),
    Move {
        id: String,
        neighbor: String,
        offset: isize,
    },
    Layout {
        id: String,
        layout: &'static str,
    },
}

fn adjacent<'a>(
    ids: impl Iterator<Item = &'a str> + Clone,
    id: &str,
    offset: isize,
) -> Option<&'a str> {
    let index = ids.clone().position(|candidate| candidate == id)?;
    ids.skip(index.checked_add_signed(offset)?).next()
}

fn neighbor<'a>(model: &'a Snapshot, id: &str, offset: isize) -> Option<&'a str> {
    adjacent(
        model.windows.iter().map(|window| window.id.as_str()),
        id,
        offset,
    )
}

fn action_item(
    label: &'static str,
    view: &WeakEntity<TmuxView>,
    session: &SessionTarget,
    action: Option<Action>,
) -> PopupMenuItem {
    let (view, session) = (view.clone(), session.clone());
    PopupMenuItem::new(label)
        .disabled(action.is_none())
        .on_click(move |_, window, cx| {
            if let Some(action) = action.clone() {
                let (view, session) = (view.clone(), session.clone());
                window.defer(cx, move |window, cx| {
                    let _ = view.update(cx, |view, cx| {
                        view.window_action(session, action, window, cx)
                    });
                });
            }
        })
}

impl TmuxView {
    pub(super) fn layout_target(&self) -> Option<SessionTarget> {
        let model = self.snapshot.as_ref()?;
        let session = SessionTarget {
            port: Rc::downgrade(&self.port),
            id: model.session_id.clone(),
            created: model.session_created.clone(),
            server: model.server.clone(),
        };
        session.current(self)?;
        Some(session)
    }

    pub(super) fn window_menu(
        menu: PopupMenu,
        view: &WeakEntity<Self>,
        session: &SessionTarget,
        id: &str,
        window: &mut Window,
        cx: &mut Context<PopupMenu>,
    ) -> PopupMenu {
        let Some(entity) = view.upgrade() else {
            return menu;
        };
        let Some(model) = session.current(entity.read(cx)) else {
            return menu;
        };
        let Some(target) = model.windows.iter().find(|candidate| candidate.id == id) else {
            return menu;
        };
        let multiple_panes = target.panes.len() > 1;
        let menu = menu.item(action_item(
            tr("Rename window…"),
            view,
            session,
            Some(Action::Rename(Target::Window(id.to_owned()))),
        ));
        let menu = [(tr("Move left"), -1), (tr("Move right"), 1)].into_iter().fold(
            menu,
            |menu, (label, offset)| {
                menu.item(action_item(
                    label,
                    view,
                    session,
                    neighbor(model, id, offset).map(|neighbor| Action::Move {
                        id: id.to_owned(),
                        neighbor: neighbor.to_owned(),
                        offset,
                    }),
                ))
            },
        );
        let (view, session, id) = (view.clone(), session.clone(), id.to_owned());
        menu.submenu(tr("Pane layout"), window, cx, move |menu, _, _| {
            [
                (tr("Tiled"), "tiled"),
                (tr("Even horizontal"), "even-horizontal"),
                (tr("Even vertical"), "even-vertical"),
            ]
            .into_iter()
            .fold(menu, |menu, (label, layout)| {
                menu.item(action_item(
                    label,
                    &view,
                    &session,
                    multiple_panes.then(|| Action::Layout {
                        id: id.clone(),
                        layout,
                    }),
                ))
            })
        })
    }

    pub(crate) fn layout_options(
        menu: PopupMenu,
        view: &WeakEntity<Self>,
        window: &mut Window,
        cx: &mut Context<PopupMenu>,
    ) -> PopupMenu {
        let Some(entity) = view.upgrade() else {
            return menu;
        };
        let tmux = entity.read(cx);
        let (Some(session), Some(active)) = (tmux.layout_target(), tmux.active()) else {
            return menu;
        };
        let window_id = active.id.clone();
        let pane_id = tmux.location.pane(active).to_owned();
        let menu = menu.separator().item(action_item(
            tr("Rename session…"),
            view,
            &session,
            Some(Action::Rename(Target::Session)),
        ));
        let window_view = view.clone();
        let window_target = window_id.clone();
        let menu = menu.submenu(tr("Window actions"), window, cx, move |menu, window, cx| {
            Self::window_menu(menu, &window_view, &session, &window_target, window, cx)
        });
        let pane_view = view.clone();
        menu.submenu(tr("Pane actions"), window, cx, move |menu, _, cx| {
            Self::pane_menu(menu, &pane_view, &window_id, &pane_id, cx)
        })
    }

    fn window_action(
        &mut self,
        session: SessionTarget,
        action: Action,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(model) = session.current(self) else {
            return;
        };
        if let Action::Rename(target) = action {
            if let Some(name) = target.name(model).map(str::to_owned) {
                self.open_rename(session, target, name, window, cx);
            }
            return;
        }

        let result = match action {
            Action::Move {
                id,
                neighbor: captured,
                offset,
            } if neighbor(model, &id, offset) == Some(&captured) => self
                .port
                .borrow_mut()
                .command(|control| control.swap_windows(&id, &captured)),
            Action::Layout { id, layout }
                if model
                    .windows
                    .iter()
                    .any(|window| window.id == id && window.panes.len() > 1) =>
            {
                self.port
                    .borrow_mut()
                    .command(|control| control.select_layout(&id, layout))
            }
            _ => Err(tr("The tmux window or its layout changed. Open the menu again.").into()),
        };
        if let Err(reason) = result {
            self.status = reason;
        }
        self.focus(window, cx);
        cx.notify();
    }

    fn open_rename(
        &mut self,
        session: SessionTarget,
        target: Target,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let input = cx.new(|cx| InputState::new(window, cx).default_value(name));
        let events =
            cx.subscribe_in(
                &input,
                window,
                |view, _, event: &InputEvent, window, cx| match event {
                    InputEvent::Change => {
                        if let Some(rename) = &mut view.rename {
                            rename.error = None;
                            cx.notify();
                        }
                    }
                    InputEvent::PressEnter { secondary: false } => view.submit_rename(window, cx),
                    _ => {}
                },
            );
        self.rename = Some(Rename {
            session,
            target,
            input: input.clone(),
            error: None,
            _events: events,
        });
        input.update(cx, |input, cx| input.focus(window, cx));
        // The first frame callback runs before the new input has a dispatch node.
        let initial = input.read(cx).value();
        window.on_next_frame(move |window, _| {
            window.on_next_frame(move |window, cx| {
                let state = input.read(cx);
                let focus = state.focus_handle(cx);
                if focus.is_focused(window) && state.value() == initial {
                    focus.dispatch_action(&SelectAll, window, cx);
                }
            });
        });
        cx.notify();
    }

    fn submit_rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(rename) = &self.rename else { return };
        let name = rename.input.read(cx).value();
        let result = if rename
            .session
            .current(self)
            .and_then(|model| rename.target.name(model))
            .is_none()
        {
            Err(tr("The tmux rename target is no longer available.").into())
        } else if name.trim().is_empty() {
            Err(tr("Enter a name.").into())
        } else if self.port.borrow().session.is_none() {
            Err(tr("There is no tmux connection.").into())
        } else {
            self.port
                .borrow_mut()
                .command(|control| match &rename.target {
                    Target::Session => control.rename_session(&name),
                    Target::Window(id) => control.rename_window(id, &name),
                })
        };
        match result {
            Ok(()) => self.cancel_rename(window, cx),
            Err(reason) => {
                if let Some(rename) = &mut self.rename {
                    rename.error = Some(reason);
                    rename.input.update(cx, |input, cx| input.focus(window, cx));
                }
                cx.notify();
            }
        }
    }

    fn cancel_rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.rename = None;
        self.focus(window, cx);
        cx.notify();
    }

    pub(crate) fn smoke_open_window_rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let session = self.layout_target().unwrap();
        let target = Target::Window(self.active().unwrap().id.clone());
        self.window_action(session, Action::Rename(target), window, cx);
    }

    pub(crate) fn smoke_rename_status(
        &self,
        window: &Window,
        cx: &App,
    ) -> Option<(SharedString, Option<&str>, bool)> {
        let rename = self.rename.as_ref()?;
        let input = rename.input.read(cx);
        Some((
            input.value(),
            rename.error.as_deref(),
            input.focus_handle(cx).is_focused(window),
        ))
    }

    pub(crate) fn smoke_rename_rejection(&mut self, cx: &mut Context<Self>) {
        let model = self.snapshot.clone().unwrap();
        self.apply(
            vec![
                super::Update::Error("duplicate session: Preview".into()),
                super::Update::Snapshot(model),
            ],
            cx,
        );
        assert_eq!(self.error(), Some("duplicate session: Preview"));
    }

    pub(super) fn rename_editor(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let rename = self.rename.as_ref()?;
        let theme = cx.theme();
        let border = theme.border;
        let danger = theme.danger;
        Some(
            div()
                .id("tmux-rename")
                .flex()
                .flex_none()
                .flex_col()
                .gap(rems(0.25))
                .p(rems(0.5))
                .border_b_1()
                .border_color(border)
                .text_size(rems(0.8))
                .on_action(cx.listener(|view, _: &Escape, window, cx| {
                    view.cancel_rename(window, cx);
                }))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(rems(0.5))
                        .child(rename.target.title())
                        .child(Input::new(&rename.input).small().w(rems(14.)))
                        .child(
                            Button::new("tmux-rename-save")
                                .small()
                                .primary()
                                .child(tr("Rename"))
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.submit_rename(window, cx)
                                })),
                        )
                        .child(
                            Button::new("tmux-rename-cancel")
                                .small()
                                .ghost()
                                .child(tr("Cancel"))
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.cancel_rename(window, cx)
                                })),
                        ),
                )
                .children(
                    rename
                        .error
                        .as_ref()
                        .map(|error| div().text_color(danger).child(error.clone())),
                ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::adjacent;

    #[test]
    fn reorder_uses_adjacent_window_ids_even_when_indexes_have_gaps() {
        let windows = [(2, "@8"), (10, "@3"), (21, "@4")];
        let neighbor = |target, offset| adjacent(windows.iter().map(|(_, id)| *id), target, offset);
        assert_eq!(neighbor("@8", -1), None);
        assert_eq!(neighbor("@8", 1), Some("@3"));
        assert_eq!(neighbor("@3", -1), Some("@8"));
        assert_eq!(neighbor("@3", 1), Some("@4"));
        assert_eq!(neighbor("@4", 1), None);
        assert_eq!(neighbor("@1", 1), None);
    }
}
