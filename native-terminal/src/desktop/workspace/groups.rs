//! Groups open in the library window, which edits them.
use super::Workspace;
use gpui::{Context, Window};

impl Workspace {
    /// Opens a Group, or a new one inside `parent`, in the library window's Group editor.
    pub(super) fn edit_group(
        &mut self,
        id: Option<&str>,
        parent: Option<&str>,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let action = match id {
            Some(id) => crate::connections::Open::EditGroup(id.to_owned()),
            None => crate::connections::Open::NewGroup(parent.map(str::to_owned)),
        };
        crate::connections::open_in_library(action, cx);
    }
}
