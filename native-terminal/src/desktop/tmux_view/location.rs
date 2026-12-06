//! The window and pane this client shows inside the attached tmux session.
use crate::tmux_control::{Snapshot, Window};

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Location {
    window: Option<String>,
    pane: Option<String>,
}

impl Location {
    pub(super) fn switch_window(&mut self, id: &str) {
        if self.window.as_deref() != Some(id) {
            self.window = Some(id.to_owned());
            self.pane = None;
        }
    }

    pub(super) fn switch_pane(&mut self, id: &str) {
        self.pane = Some(id.to_owned());
    }

    pub(super) fn window<'a>(&self, model: &'a Snapshot) -> Option<&'a Window> {
        self.window
            .as_ref()
            .and_then(|id| model.windows.iter().find(|window| &window.id == id))
            .or_else(|| {
                model
                    .windows
                    .iter()
                    .find(|window| window.id == model.active_window_id)
            })
            .or_else(|| model.windows.first())
    }

    pub(super) fn pane<'a>(&self, window: &'a Window) -> &'a str {
        self.pane
            .as_ref()
            .and_then(|id| {
                window
                    .panes
                    .iter()
                    .find(|pane| &pane.id == id && pane.visible)
            })
            .map_or(window.active_pane_id.as_str(), |pane| pane.id.as_str())
    }

    pub(super) fn reconcile(&mut self, model: &Snapshot) {
        let Some(window) = self.window(model) else {
            *self = Self::default();
            return;
        };
        self.switch_window(&window.id);
        if self.pane.as_ref().is_some_and(|id| {
            !window
                .panes
                .iter()
                .any(|pane| &pane.id == id && pane.visible)
        }) {
            self.pane = None;
        }
    }

    pub(super) fn for_reconnect(&self, model: &Snapshot) -> Self {
        let Some(window) = self.window(model) else {
            return Self::default();
        };
        Self {
            window: Some(window.id.clone()),
            pane: Some(self.pane(window).to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tmux_control::Pane;

    fn model() -> Snapshot {
        Snapshot {
            session_id: "$1".into(),
            session_name: "main".into(),
            session_created: "4".into(),
            server: "5:6".into(),
            destroy_unattached: false,
            active_window_id: "@1".into(),
            windows: (1..=2)
                .map(|i| Window {
                    id: format!("@{i}"),
                    name: "shell".into(),
                    index: i,
                    active_pane_id: format!("%{i}"),
                    width: 80,
                    height: 24,
                    zoomed: false,
                    panes: (0..=1)
                        .map(|j| Pane {
                            id: format!("%{}", i + 10 * j),
                            left: 40 * j as u16,
                            top: 0,
                            width: 40,
                            height: 24,
                            active: j == 0,
                            visible: true,
                            dead: false,
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    #[test]
    fn client_location_restores_a_visible_pane_without_changing_tmux_selection() {
        let mut model = model();
        let mut location = Location::default();
        location.switch_window("@2");
        location.switch_pane("%12");
        let mut restored = location.for_reconnect(&model);
        restored.reconcile(&model);
        let selected = restored.window(&model).unwrap();
        assert_eq!(
            (selected.id.as_str(), restored.pane(selected)),
            ("@2", "%12")
        );
        assert_eq!(model.active_window_id, "@1");
        assert_eq!(selected.active_pane_id, "%2");
        model.windows[1].panes[1].visible = false;
        restored.reconcile(&model);
        assert_eq!(restored.pane(restored.window(&model).unwrap()), "%2");
        model.windows.pop();
        restored.reconcile(&model);
        let fallback = restored.window(&model).unwrap();
        assert_eq!(
            (fallback.id.as_str(), restored.pane(fallback)),
            ("@1", "%1")
        );
    }
}
