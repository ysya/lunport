pub const LIBRARY: usize = 0;

#[derive(Default)]
pub struct Layout {
    pub active: usize,
    pub docked: Option<usize>,
    pub dock_visible: bool,
    pub maximized: bool,
    // Most recently used first. The docked item remains here for undocking.
    history: Vec<usize>,
}

impl Layout {
    pub fn select(&mut self, id: usize) {
        if self.docked == Some(id) {
            self.dock_visible = true;
            return;
        }
        self.maximized = false;
        self.history.retain(|item| *item != id);
        self.history.insert(0, id);
        self.active = id;
    }

    pub fn dock(&mut self, id: usize) {
        self.maximized = false;
        self.docked = Some(id);
        self.dock_visible = true;
        if self.active == id {
            self.fallback();
        }
    }

    pub fn undock(&mut self) {
        if let Some(id) = self.docked.take() {
            self.dock_visible = false;
            self.select(id);
        }
    }

    pub fn close(&mut self, id: usize) {
        self.history.retain(|item| *item != id);
        if self.docked == Some(id) {
            self.maximized = false;
            self.docked = None;
            self.dock_visible = false;
        }
        if self.active == id {
            self.fallback();
        }
    }

    fn fallback(&mut self) {
        self.active = self
            .history
            .iter()
            .copied()
            .find(|id| Some(*id) != self.docked)
            .unwrap_or(LIBRARY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docking_a_shell_returns_to_its_previous_document() {
        let mut layout = Layout::default();
        layout.select(1);
        layout.select(2);
        layout.dock(2);
        assert_eq!(layout.active, 1);
        layout.select(LIBRARY);
        layout.dock_visible = false;
        layout.select(2);
        assert!(layout.dock_visible);
        assert_eq!(layout.active, LIBRARY);
        layout.undock();
        assert_eq!(layout.active, 2);
        assert!(layout.docked.is_none());
        layout.close(2);
        assert_eq!(layout.active, LIBRARY);
    }

    #[test]
    fn replacing_and_closing_a_dock_preserves_other_tabs() {
        let mut layout = Layout::default();
        layout.select(1);
        layout.dock(1);
        layout.select(2);
        layout.dock(2);
        assert_eq!(layout.active, 1);
        layout.maximized = true;
        layout.select(1);
        assert!(!layout.maximized);
        layout.close(1);
        assert_eq!(layout.active, LIBRARY);
        assert_eq!(layout.docked, Some(2));
        layout.close(2);
        assert!(layout.docked.is_none());
    }
}
