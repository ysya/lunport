//! The saved navigation order of Groups, changed one sibling position at a time.
use super::*;
use crate::sync::{group_order, record_commands, record_repository::RecordRevision};

/// The order as the person saw it. A change is saved only while the library still holds this order.
#[derive(Clone, Debug, Default)]
pub(super) struct SavedOrder {
    ids: Vec<String>,
    revision: Option<RecordRevision>,
    blocked: bool,
}

impl SavedOrder {
    pub(super) fn read(
        state: &SyncStateV3,
        account_keys: Option<&crate::sync::crypto::ChainKeys>,
    ) -> Self {
        let order = group_order::view(state);
        Self {
            ids: order.ids,
            revision: order.revision,
            blocked: order.blocked || group_order::blocked_by_opaque(state, account_keys),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupMove {
    Up,
    Down,
}

/// Sibling positions are replaced in place, so Groups outside the sibling list keep their ranks.
/// None when nothing would change.
fn moved(
    ids: &[String],
    siblings: &[String],
    moving: &str,
    target: &str,
    after: bool,
) -> Option<Vec<String>> {
    let listed = |id: &str| siblings.iter().any(|sibling| sibling == id);
    if moving == target || !listed(moving) || !listed(target) {
        return None;
    }
    let mut reordered: Vec<&str> = siblings
        .iter()
        .map(String::as_str)
        .filter(|id| *id != moving)
        .collect();
    let at = reordered.iter().position(|id| *id == target)? + usize::from(after);
    reordered.insert(at, moving);
    let mut next = reordered.into_iter();
    let result: Vec<String> = ids
        .iter()
        .chain(siblings.iter().filter(|id| !ids.contains(id)))
        .map(|id| {
            if listed(id) {
                next.next().unwrap_or(id).to_owned()
            } else {
                id.clone()
            }
        })
        .collect();
    (result != ids).then_some(result)
}

impl Groups {
    fn compare(&self, a: &GroupView, b: &GroupView) -> std::cmp::Ordering {
        let rank = |g: &GroupView| {
            self.order
                .ids
                .iter()
                .position(|id| id == &g.group.id)
                .unwrap_or(usize::MAX)
        };
        let name = |g: &GroupView| g.group.payload.name.to_lowercase();
        rank(a)
            .cmp(&rank(b))
            .then_with(|| name(a).cmp(&name(b)))
            .then_with(|| a.group.payload.name.cmp(&b.group.payload.name))
            .then_with(|| a.group.id.cmp(&b.group.id))
    }

    /// The Groups under one parent of one library, in navigation order.
    fn children<'a>(&'a self, scope: &HostScope, parent: Option<&str>) -> Vec<&'a GroupView> {
        let mut rows: Vec<_> = self
            .entries
            .iter()
            .filter(|g| {
                g.group_error.is_none()
                    && &g.group.scope == scope
                    && g.group.payload.parent_id.as_deref() == parent
            })
            .collect();
        rows.sort_by(|a, b| self.compare(a, b));
        rows
    }

    /// Every Group with its depth: a parent before its children, siblings by their saved position and
    /// then by name. A Group that needs review is listed last.
    pub fn ordered(&self) -> Vec<(usize, &GroupView)> {
        let mut scopes: Vec<&HostScope> = Vec::new();
        for group in &self.entries {
            if !scopes.contains(&&group.group.scope) {
                scopes.push(&group.group.scope);
            }
        }
        let mut out: Vec<(usize, &GroupView)> = Vec::with_capacity(self.entries.len());
        for scope in scopes {
            let mut pending: Vec<(usize, &GroupView)> = self
                .children(scope, None)
                .into_iter()
                .rev()
                .map(|g| (0, g))
                .collect();
            while let Some((depth, group)) = pending.pop() {
                out.push((depth, group));
                pending.extend(
                    self.children(scope, Some(&group.group.id))
                        .into_iter()
                        .rev()
                        .map(|g| (depth + 1, g)),
                );
            }
        }
        let mut rest: Vec<_> = self
            .entries
            .iter()
            .filter(|g| !out.iter().any(|(_, listed)| std::ptr::eq(*listed, *g)))
            .collect();
        rest.sort_by(|a, b| self.compare(a, b));
        out.extend(rest.into_iter().map(|g| (0, g)));
        out
    }

    /// Whether Groups have a saved order other than by name.
    pub fn custom_order(&self) -> bool {
        !self.order.ids.is_empty()
    }

    /// The order cannot be changed while Sync has to be reviewed.
    pub fn order_paused(&self) -> bool {
        self.order.blocked
    }

    fn moved(&self, group: &GroupView, direction: GroupMove) -> Option<Vec<String>> {
        let siblings = self.siblings(group)?;
        let at = siblings.iter().position(|id| id == &group.group.id)?;
        let target = match direction {
            GroupMove::Up => siblings.get(at.checked_sub(1)?)?,
            GroupMove::Down => siblings.get(at + 1)?,
        };
        moved(
            &self.order.ids,
            &siblings,
            &group.group.id,
            target,
            direction == GroupMove::Down,
        )
    }

    /// The order with `group` just before or after `target`, a Group that shares its parent. None when nothing would change.
    fn placed(&self, group: &GroupView, target: &str, after: bool) -> Option<Vec<String>> {
        let siblings = self.siblings(group)?;
        moved(&self.order.ids, &siblings, &group.group.id, target, after)
    }

    /// The ids of the Groups that share `group`'s parent, in their order, while the order can change.
    fn siblings(&self, group: &GroupView) -> Option<Vec<String>> {
        if self.order.blocked || group.group_error.is_some() {
            return None;
        }
        Some(
            self.children(&group.group.scope, group.group.payload.parent_id.as_deref())
                .into_iter()
                .map(|g| g.group.id.clone())
                .collect(),
        )
    }

    /// Whether the Group has a sibling to trade places with in that direction.
    pub fn can_move(&self, group: &GroupView, direction: GroupMove) -> bool {
        self.moved(group, direction).is_some()
    }
}

impl DesktopCore {
    /// Move a Group one place among the Groups that share its parent.
    pub fn move_group(
        &self,
        reviewed: &Groups,
        group: &GroupView,
        direction: GroupMove,
    ) -> Result<(), String> {
        let ids = reviewed
            .moved(group, direction)
            .ok_or("This Group cannot move further in that direction.")?;
        self.save_group_order(reviewed, ids)
    }

    /// Place a Group just before or after another Group that shares its parent, as dragging it in the library does.
    pub fn place_group(
        &self,
        reviewed: &Groups,
        group: &GroupView,
        target: &str,
        after: bool,
    ) -> Result<(), String> {
        let ids = reviewed
            .placed(group, target, after)
            .ok_or("This Group cannot be placed there.")?;
        self.save_group_order(reviewed, ids)
    }

    /// Drop the saved order, so Groups are listed by name again.
    pub fn sort_groups_by_name(&self, reviewed: &Groups) -> Result<(), String> {
        self.save_group_order(reviewed, Vec::new())
    }

    fn save_group_order(&self, reviewed: &Groups, ids: Vec<String>) -> Result<(), String> {
        self.with_edit_env(|env| {
            let keys = env.runtime.core.lock().unwrap().account_keys.clone();
            edit_records(env, |state, now| {
                record_commands::set_group_order(
                    state,
                    keys.as_ref(),
                    &reviewed.order.ids,
                    reviewed.order.revision.as_ref(),
                    ids.clone(),
                    now,
                )
            })
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::testkit::MemKeychain;

    fn ids(values: &[&str]) -> Vec<String> {
        values.iter().map(|id| (*id).to_owned()).collect()
    }

    #[test]
    fn a_move_keeps_the_ranks_of_groups_outside_the_sibling_list() {
        assert_eq!(
            moved(
                &ids(&["a", "hidden", "b"]),
                &ids(&["a", "b", "new"]),
                "new",
                "a",
                false
            ),
            Some(ids(&["new", "hidden", "a", "b"]))
        );
        assert_eq!(
            moved(
                &ids(&["a", "hidden", "b"]),
                &ids(&["a", "b"]),
                "b",
                "a",
                false
            ),
            Some(ids(&["b", "hidden", "a"]))
        );
        assert_eq!(
            moved(&[], &ids(&["a", "b"]), "a", "b", true),
            Some(ids(&["b", "a"]))
        );
        for (moving, target) in [("child", "b"), ("a", "a")] {
            assert_eq!(
                moved(
                    &ids(&["a", "b", "child"]),
                    &ids(&["a", "b"]),
                    moving,
                    target,
                    true
                ),
                None
            );
        }
        assert_eq!(
            moved(&ids(&["a", "b"]), &ids(&["a", "b"]), "a", "b", false),
            None
        );
    }

    #[test]
    fn groups_move_among_their_siblings_and_a_stale_order_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let owner = crate::desktop_core::tests::open_fixture(
            dir.path(),
            std::sync::Arc::new(MemKeychain::default()),
        )
        .unwrap();
        let add = |name: &str, parent: Option<String>| {
            let mut draft = new_group();
            draft.name = name.into();
            draft.parent_id = parent;
            owner
                .save_group(None, &HostScope::Local, &draft, true)
                .unwrap();
        };
        add("Operations", None);
        add("Development", None);
        let named = |groups: &Groups, name: &str| {
            groups
                .entries
                .iter()
                .find(|g| g.group.payload.name == name)
                .unwrap()
                .clone()
        };
        let operations = named(&owner.snapshot().unwrap().groups, "Operations");
        add("Staging", Some(operations.group.id.clone()));
        let listed = |groups: &Groups| -> Vec<(usize, String)> {
            groups
                .ordered()
                .into_iter()
                .map(|(depth, g)| (depth, g.group.payload.name.clone()))
                .collect()
        };
        let by_name = owner.snapshot().unwrap().groups;
        assert!(!by_name.custom_order() && !by_name.order_paused());
        assert_eq!(
            listed(&by_name),
            [
                (0, "Development".to_owned()),
                (0, "Operations".into()),
                (1, "Staging".into())
            ]
        );
        let development = named(&by_name, "Development");
        let staging = named(&by_name, "Staging");
        assert!(!by_name.can_move(&development, GroupMove::Up));
        assert!(!by_name.can_move(&staging, GroupMove::Down));
        assert!(owner
            .move_group(&by_name, &staging, GroupMove::Up)
            .is_err());
        owner
            .move_group(&by_name, &development, GroupMove::Down)
            .unwrap();
        assert!(owner
            .move_group(&by_name, &operations, GroupMove::Down)
            .is_err());
        let custom = owner.snapshot().unwrap().groups;
        assert!(custom.custom_order());
        assert_eq!(
            listed(&custom),
            [
                (0, "Operations".to_owned()),
                (1, "Staging".into()),
                (0, "Development".into())
            ]
        );
        drop(owner);
        let owner = crate::desktop_core::tests::open_fixture(
            dir.path(),
            std::sync::Arc::new(MemKeychain::default()),
        )
        .unwrap();
        let reopened = owner.snapshot().unwrap().groups;
        assert_eq!(listed(&reopened), listed(&custom));
        owner.sort_groups_by_name(&reopened).unwrap();
        let sorted = owner.snapshot().unwrap().groups;
        assert!(!sorted.custom_order());
        assert_eq!(listed(&sorted), listed(&by_name));
    }

    #[test]
    fn a_dragged_group_lands_beside_a_sibling_and_never_under_another_parent() {
        let dir = tempfile::tempdir().unwrap();
        let owner = crate::desktop_core::tests::open_fixture(
            dir.path(),
            std::sync::Arc::new(MemKeychain::default()),
        )
        .unwrap();
        for name in ["Development", "Operations", "Staging"] {
            let mut draft = new_group();
            draft.name = name.into();
            owner
                .save_group(None, &HostScope::Local, &draft, true)
                .unwrap();
        }
        let groups = owner.snapshot().unwrap().groups;
        let named = |groups: &Groups, name: &str| {
            groups
                .entries
                .iter()
                .find(|g| g.group.payload.name == name)
                .unwrap()
                .clone()
        };
        let names = |groups: &Groups| -> Vec<String> {
            groups
                .ordered()
                .into_iter()
                .map(|(_, g)| g.group.payload.name.clone())
                .collect()
        };
        let staging = named(&groups, "Staging");
        let development = named(&groups, "Development");
        owner
            .place_group(&groups, &staging, &development.group.id, false)
            .unwrap();
        let groups = owner.snapshot().unwrap().groups;
        assert_eq!(names(&groups), ["Staging", "Development", "Operations"]);
        let staging = named(&groups, "Staging");
        let operations = named(&groups, "Operations");
        owner
            .place_group(&groups, &staging, &operations.group.id, true)
            .unwrap();
        let groups = owner.snapshot().unwrap().groups;
        assert_eq!(names(&groups), ["Development", "Operations", "Staging"]);
        let staging = named(&groups, "Staging");
        assert!(owner
            .place_group(&groups, &staging, &staging.group.id, true)
            .is_err());
        assert!(owner
            .place_group(&groups, &staging, "not-a-sibling", false)
            .is_err());
    }
}
