//! The Groups in the Workspace's list, and their order.
use super::{Source, Workspace, render::button};
use gpui::{Context, Global, SharedString, Window, div, prelude::*, px};
use lunport_service::desktop_core::{LibrarySnapshot, groups::*};

/// Present while a change to the Group order is being saved.
struct SavingGroupOrder;
impl Global for SavingGroupOrder {}

impl Workspace {
    /// The Groups in navigation order. Each can trade places with the sibling above or below it.
    pub(super) fn group_rows(
        &self,
        mut list: gpui::Stateful<gpui::Div>,
        snapshot: &LibrarySnapshot,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let colors = crate::settings::palette(cx);
        let groups = &snapshot.groups;
        let movable = !cx.has_global::<SavingGroupOrder>();
        for (depth, group) in groups.ordered() {
            let id = group.group.id.clone();
            let mut row = div()
                .flex()
                .items_center()
                .pl(px(12. * depth.min(6) as f32))
                .child(
                    div().flex_1().min_w_0().overflow_hidden().child(button(
                        colors,
                        SharedString::from(format!("group-{id}")),
                        group.group.payload.name.clone(),
                        false,
                        cx.listener({
                            let id = id.clone();
                            move |this, _, window, cx| this.edit_group(Some(&id), None, window, cx)
                        }),
                    )),
                );
            for (direction, label, key) in [
                (GroupMove::Up, "↑", "up"),
                (GroupMove::Down, "↓", "down"),
            ] {
                if !movable || !groups.can_move(group, direction) {
                    continue;
                }
                let id = id.clone();
                row = row.child(button(
                    colors,
                    SharedString::from(format!("group-{key}-{id}")),
                    label,
                    false,
                    cx.listener(move |this, _, _, cx| {
                        this.reorder_groups(Some((id.clone(), direction)), cx)
                    }),
                ));
            }
            list = list.child(row);
        }
        if movable && groups.custom_order() && !groups.order_paused() {
            list = list.child(button(
                colors,
                "sort-groups-by-name",
                "Sort groups by name",
                false,
                cx.listener(|this, _, _, cx| this.reorder_groups(None, cx)),
            ));
        }
        list
    }

    /// Move one Group among its siblings, or drop the saved order when no Group is named.
    fn reorder_groups(&mut self, change: Option<(String, GroupMove)>, cx: &mut Context<Self>) {
        let (Source::Owned { core, .. }, Some(snapshot)) = (&self.source, &self.records) else {
            return;
        };
        if snapshot.account_locked || cx.has_global::<SavingGroupOrder>() {
            return;
        }
        let reviewed = snapshot.groups.clone();
        let core = core.clone();
        cx.set_global(SavingGroupOrder);
        self.notice = None;
        let save = cx.background_executor().spawn(async move {
            match change {
                Some((id, direction)) => {
                    let group = reviewed
                        .entries
                        .iter()
                        .find(|g| g.group.id == id)
                        .ok_or("This Group is no longer in the library.")?;
                    core.move_group(&reviewed, group, direction)
                }
                None => core.sort_groups_by_name(&reviewed),
            }
        });
        cx.spawn(async move |workspace, cx| {
            let result = save.await;
            let _ = workspace.update(cx, |this, cx| {
                cx.remove_global::<SavingGroupOrder>();
                this.notice = result.err();
                this.refresh(cx);
            });
        })
        .detach();
        cx.notify();
    }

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
