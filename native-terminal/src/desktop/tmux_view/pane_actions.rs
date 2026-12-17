//! Actions bound to a pane in the original attached window.
use crate::i18n::tr;
use super::{TmuxView, window_actions::SessionTarget};
use crate::ui;
use gpui::{App, Context, WeakEntity, Window};
use gpui_component::menu::{PopupMenu, PopupMenuItem};

#[derive(Clone)]
pub(super) struct PaneTarget {
    session: SessionTarget,
    pub(super) window_id: String,
    pub(super) pane_id: String,
}

#[derive(Clone, Copy)]
pub(super) struct PaneState {
    pub(super) dead: bool,
    pub(super) pane_count: usize,
    zoomed: bool,
    visible: bool,
}

#[derive(Clone, Copy)]
pub(super) enum PaneAction {
    ToggleZoom { zoomed: bool },
    Break,
    Restart,
    Close,
}

impl PaneAction {
    fn allowed(self, state: PaneState) -> bool {
        match self {
            Self::ToggleZoom { zoomed } => {
                zoomed == state.zoomed && state.pane_count > 1 && state.visible
            }
            Self::Break => !state.dead && state.pane_count > 1,
            Self::Restart => state.dead,
            Self::Close => true,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::ToggleZoom { zoomed: false } => tr("Zoom pane"),
            Self::ToggleZoom { zoomed: true } => tr("Restore pane layout"),
            Self::Break => tr("Move pane to a new window"),
            Self::Restart => tr("Restart pane"),
            Self::Close => tr("Close pane…"),
        }
    }
}

impl PaneTarget {
    pub(super) fn is_same_port(&self, view: &TmuxView) -> bool {
        self.session.same_port(view)
    }
}

impl TmuxView {
    pub(super) fn pane_target(&self, window_id: &str, pane_id: &str) -> Option<PaneTarget> {
        let target = PaneTarget {
            session: self.layout_target()?,
            window_id: window_id.to_owned(),
            pane_id: pane_id.to_owned(),
        };
        self.pane_state(&target)?;
        Some(target)
    }

    pub(super) fn pane_state(&self, target: &PaneTarget) -> Option<PaneState> {
        let window = target
            .session
            .current(self)?
            .windows
            .iter()
            .find(|w| w.id == target.window_id)?;
        let pane = window.panes.iter().find(|p| p.id == target.pane_id)?;
        Some(PaneState {
            dead: pane.dead,
            zoomed: window.zoomed,
            visible: pane.visible,
            pane_count: window.panes.len(),
        })
    }

    pub(super) fn pane_menu(
        menu: PopupMenu,
        view: &WeakEntity<Self>,
        window_id: &str,
        pane_id: &str,
        cx: &App,
    ) -> PopupMenu {
        let Some(target) = view
            .upgrade()
            .and_then(|view| view.read(cx).pane_target(window_id, pane_id))
        else {
            return menu;
        };
        Self::captured_pane_menu(menu, view, &target, cx)
    }

    pub(super) fn captured_pane_menu(
        mut menu: PopupMenu,
        view: &WeakEntity<Self>,
        target: &PaneTarget,
        cx: &App,
    ) -> PopupMenu {
        let Some(entity) = view.upgrade() else {
            return menu;
        };
        let this = entity.read(cx);
        let Some(state) = this.pane_state(target) else {
            return menu;
        };
        for action in [
            PaneAction::ToggleZoom {
                zoomed: state.zoomed,
            },
            PaneAction::Break,
            PaneAction::Restart,
            PaneAction::Close,
        ] {
            let disabled = this.ending || !action.allowed(state);
            let item = if matches!(action, PaneAction::Close) {
                ui::danger_item(action.label(), None, disabled, cx)
            } else {
                PopupMenuItem::new(action.label()).disabled(disabled)
            };
            let (view, target) = (view.clone(), target.clone());
            menu = menu.item(item.on_click(move |_, window, cx| {
                let (view, target) = (view.clone(), target.clone());
                window.defer(cx, move |window, cx| {
                    let _ =
                        view.update(cx, |this, cx| this.pane_action(&target, action, window, cx));
                });
            }));
        }
        menu
    }

    pub(super) fn pane_action(
        &mut self,
        target: &PaneTarget,
        action: PaneAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.ending
            || !self
                .pane_state(target)
                .is_some_and(|state| action.allowed(state))
        {
            return;
        }
        let id = &target.pane_id;
        let result = match action {
            PaneAction::ToggleZoom { .. } => self.port.borrow_mut().command(|c| c.toggle_zoom(id)),
            PaneAction::Break => self.port.borrow_mut().command(|c| c.break_pane(id)),
            PaneAction::Restart => self.port.borrow_mut().command(|c| c.respawn_pane(id)),
            PaneAction::Close => {
                self.request_close_pane(target.clone(), window, cx);
                return;
            }
        };
        match result {
            Ok(()) if matches!(action, PaneAction::Break) => self.focus.focus(window),
            Ok(()) => self.focus(window, cx),
            Err(reason) => self.status = reason,
        }
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::{PaneAction, PaneState};

    #[test]
    fn live_panes_can_move_and_dead_panes_can_restart() {
        let mut pane = PaneState {
            dead: false,
            zoomed: false,
            pane_count: 2,
            visible: true,
        };
        assert!(PaneAction::ToggleZoom { zoomed: false }.allowed(pane));
        assert!(PaneAction::Break.allowed(pane));
        assert!(!PaneAction::Restart.allowed(pane));
        assert!(PaneAction::Close.allowed(pane));

        pane.dead = true;
        assert!(PaneAction::Restart.allowed(pane));
        assert!(!PaneAction::Break.allowed(pane));
        assert!(PaneAction::Close.allowed(pane));
    }

    #[test]
    fn rejects_stale_zoom_and_requires_siblings_for_zoom_and_move() {
        let mut pane = PaneState {
            dead: false,
            zoomed: true,
            pane_count: 2,
            visible: true,
        };
        assert!(!PaneAction::ToggleZoom { zoomed: false }.allowed(pane));
        assert!(PaneAction::ToggleZoom { zoomed: true }.allowed(pane));

        pane.visible = false;
        assert!(!PaneAction::ToggleZoom { zoomed: true }.allowed(pane));

        pane.zoomed = false;
        pane.visible = true;
        pane.pane_count = 1;
        assert!(!PaneAction::ToggleZoom { zoomed: false }.allowed(pane));
        assert!(!PaneAction::Break.allowed(pane));
    }
}
