//! What two devices' changes to different records did to each other: a host or group left in a group the other device deleted, groups
//! moved into each other, one name given twice. No record is in conflict then, so the server takes both changes; the device whose
//! change came last puts the library right, with an ordinary edit. Only one device does, however many read both changes, and it is the
//! one that still knows what the library looked like before the other change.
use super::{
    crypto::VaultKeys,
    notices::{Record, Settled},
    payload::{Data, Identity},
    projection_state::Ledger,
    replica::Replica,
    wire::{invalid, number},
};
use crate::{
    error::AppError,
    sync::{
        record::{record_key, LocalRecord, RecordKind},
        record_groups::{materialize, resolve_with_path},
        record_repository::{self as repo, RepositorySnapshot},
        records_v3::{self, GroupPayload, GroupRecord, HostPayload, HostRecord, HostScope, InheritedField, SyncStateV3, TypedRecord},
    },
};
use std::collections::{BTreeMap, BTreeSet};

/// The longest alias or group name a number is added to; a longer one is cut before it.
const NAME_CHARS: usize = 128;

/// `after`, the library as a delta writes it over `before`, with the relations this device has to put right, and what to tell the
/// person about it. A library whose writes are blocked is left as it is.
pub(super) fn repair(before: &SyncStateV3, after: &SyncStateV3, keys: &VaultKeys, now: u64) -> Result<(SyncStateV3, Vec<Settled>), AppError> {
    let mut next = after.clone();
    let mut settled = vec![];
    if records_v3::account_writes_blocked(after) {
        return Ok((next, settled));
    }
    let scopes: Vec<_> = std::iter::once(HostScope::Local)
        .chain(after.spaces.iter().filter(|(_, space)| !space.missing).map(|(id, _)| HostScope::Space { space_id: id.clone() }))
        .collect();
    for scope in scopes {
        let mut repair = Repair { before, keys, now, scope, next, settled };
        repair.leave_deleted_groups()?;
        repair.undo_loops()?;
        repair.number_names()?;
        (next, settled) = (repair.next, repair.settled);
    }
    Ok((next, settled))
}

/// The hosts and groups that name a deleted jump host in `after` and did not in `before`. Which host to go through instead is the
/// person's to say, so they stay as they are.
pub(super) fn lost_jumps(before: &SyncStateV3, after: &SyncStateV3) -> Vec<Settled> {
    let (Ok(old), Ok(new)) = (repo::snapshot(before), repo::snapshot(after)) else {
        return vec![];
    };
    // A host whose space is not on this device is out of reach, not deleted.
    let deleted = |id: &str| {
        let key = record_key(RecordKind::Host, id);
        std::iter::once(&after.local.hosts).chain(after.spaces.values().map(|space| &space.records)).any(|rows| rows.get(&key).is_some_and(|row| row.record.deleted))
            && !new.hosts.iter().any(|view| view.host.id == id)
    };
    let used = |library: &RepositorySnapshot| -> Vec<(Record, String, String, Vec<String>)> {
        let hosts = library.hosts.iter().map(|view| &view.host).filter(|host| !host.payload.inherit.contains(&InheritedField::Jump));
        let groups = library.groups.iter().map(|view| &view.group);
        hosts
            .map(|host| (Record::Host, host.id.clone(), host.payload.alias.clone(), host.payload.jump.clone()))
            .chain(groups.map(|group| (Record::Group, group.id.clone(), group.payload.name.clone(), group.payload.defaults.jump.clone().unwrap_or_default())))
            .collect()
    };
    let known = used(&old);
    let gone_before = |record: Record, id: &str, jump: &str| {
        !old.hosts.iter().any(|view| view.host.id == jump) && known.iter().any(|(kind, known, _, jumps)| *kind == record && known == id && jumps.iter().any(|used| used == jump))
    };
    used(&new)
        .into_iter()
        .flat_map(|(record, id, name, jumps)| {
            let lost: Vec<_> = jumps.into_iter().filter(|jump| deleted(jump) && !gone_before(record, &id, jump)).collect();
            lost.into_iter().map(move |jump| (record, name.clone(), jump))
        })
        .map(|(record, name, jump)| Settled::JumpLost {
            record,
            name,
            jump: old.hosts.iter().find(|view| view.host.id == jump).map(|view| view.host.payload.alias.clone()),
        })
        .collect()
}

/// When the version of a record this device holds was written: its place in the library's history, after every other one while this
/// device has not sent it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Written {
    at: u64,
    here: bool,
}

struct Repair<'a> {
    before: &'a SyncStateV3,
    keys: &'a VaultKeys,
    now: u64,
    scope: HostScope,
    next: SyncStateV3,
    settled: Vec<Settled>,
}
fn rows<'a>(state: &'a SyncStateV3, scope: &HostScope, kind: RecordKind) -> Option<&'a BTreeMap<String, LocalRecord>> {
    match scope {
        HostScope::Local if kind == RecordKind::Group => Some(&state.local.groups),
        HostScope::Local => Some(&state.local.hosts),
        HostScope::Space { space_id } => state.spaces.get(space_id).map(|space| &space.records),
    }
}
impl Repair<'_> {
    fn identity(&self, kind: RecordKind, id: &str) -> Identity {
        Identity { kind: kind.as_str().into(), id: id.into(), scope: Some(self.scope.clone()) }
    }
    fn written(&self, kind: RecordKind, id: &str) -> Result<Option<Written>, AppError> {
        let owner = self.next.local.central.as_ref().ok_or_else(invalid)?;
        let replica: &Replica = owner.replica.as_ref().ok_or_else(invalid)?;
        let opaque = self.identity(kind, id).opaque(self.keys)?;
        if replica.pending.contains_key(&opaque) {
            return Ok(Some(Written { at: u64::MAX, here: true }));
        }
        replica
            .current
            .get(&opaque)
            .map(|base| Ok(Written { at: number(&base.version.sequence, false)?, here: base.version.envelope.header.author == owner.control.device.id }))
            .transpose()
    }
    fn hosts(&self) -> Result<Vec<(String, HostPayload)>, AppError> {
        rows(&self.next, &self.scope, RecordKind::Host)
            .into_iter()
            .flat_map(BTreeMap::values)
            .filter(|row| row.record.kind == RecordKind::Host)
            .filter_map(|row| match records_v3::decode_host(&row.record, self.scope.clone()) {
                Ok(TypedRecord::Live(host)) => Some(Ok((host.id, host.payload))),
                Ok(TypedRecord::Tombstone { .. }) => None,
                Err(_) => Some(Err(invalid())),
            })
            .collect()
    }
    fn groups(&self) -> Result<BTreeMap<String, GroupPayload>, AppError> {
        rows(&self.next, &self.scope, RecordKind::Group)
            .into_iter()
            .flat_map(BTreeMap::values)
            .filter(|row| row.record.kind == RecordKind::Group)
            .filter_map(|row| match records_v3::decode_group(&row.record, self.scope.clone()) {
                Ok(TypedRecord::Live(group)) => Some(Ok((group.id, group.payload))),
                Ok(TypedRecord::Tombstone { .. }) => None,
                Err(_) => Some(Err(invalid())),
            })
            .collect()
    }
    /// The group was deleted, as against one this device never read.
    fn deleted(&self, id: &str) -> bool {
        rows(&self.next, &self.scope, RecordKind::Group)
            .and_then(|rows| rows.get(&record_key(RecordKind::Group, id)))
            .is_some_and(|row| row.record.deleted)
    }
    /// The group as this device last synced it before the delta.
    fn synced(&self, id: &str) -> Option<GroupPayload> {
        let ledger: &Ledger = self.before.local.central_projection.as_ref()?;
        let basis = &ledger.bases.get(&self.identity(RecordKind::Group, id).opaque(self.keys).ok()?)?.wire;
        match super::conflicts::open(self.before, self.keys, &basis.version.envelope, &basis.content_hash).ok()?.data {
            Data::Group(group) => Some(group),
            _ => None,
        }
    }
    /// The deleted group as it last was: this device's row before the delta, or, where this device deleted it, the synced version.
    fn last(&self, id: &str) -> Option<GroupPayload> {
        let row = rows(self.before, &self.scope, RecordKind::Group)?.get(&record_key(RecordKind::Group, id));
        match row.map(|row| records_v3::decode_group(&row.record, self.scope.clone())) {
            Some(Ok(TypedRecord::Live(group))) => Some(group.payload),
            _ => self.synced(id),
        }
    }
    /// The deleted groups from `id` up, nearest first, and the first one above them that is still there.
    fn above(&self, live: &BTreeMap<String, GroupPayload>, id: &str) -> (Vec<(String, GroupPayload)>, Option<String>) {
        let (mut gone, mut seen, mut cursor) = (vec![], BTreeSet::new(), Some(id.to_owned()));
        while let Some(id) = cursor.filter(|id| seen.insert(id.clone())) {
            if live.contains_key(&id) {
                return (gone, Some(id));
            }
            cursor = self.last(&id).and_then(|group| {
                let parent = group.parent_id.clone();
                gone.push((id, group));
                parent
            });
        }
        (gone, None)
    }
    fn write(&mut self, kind: RecordKind, id: &str, data: &Data) -> Result<(), AppError> {
        self.next = super::conflicts::write_row(&self.next, &self.identity(kind, id), data, self.now)?;
        Ok(())
    }
    /// This device is the one to act on two changes: the later of them was made here.
    fn last_here(&self, changes: [Option<Written>; 2]) -> bool {
        changes.into_iter().flatten().max().is_some_and(|last| last.here)
    }

    /// Hosts and groups in a deleted group move to the nearest group above it that is still there, or out of every group. What they
    /// had from the deleted ones becomes their own, so every host connects as it did.
    fn leave_deleted_groups(&mut self) -> Result<(), AppError> {
        let live = self.groups()?;
        let name = |id: Option<&String>| id.and_then(|id| live.get(id)).map(|group| group.name.clone());
        for (id, host) in self.hosts()? {
            let Some(parent) = host.group_id.clone().filter(|parent| !live.contains_key(parent) && self.deleted(parent)) else {
                continue;
            };
            if !self.last_here([self.written(RecordKind::Host, &id)?, self.written(RecordKind::Group, &parent)?]) {
                continue;
            }
            let (gone, to) = self.above(&live, &parent);
            let record = |(id, payload): (&String, &GroupPayload)| GroupRecord { id: id.clone(), scope: self.scope.clone(), payload: payload.clone() };
            let mut path: Vec<_> = gone.iter().map(|(id, group)| record((id, group))).collect();
            let mut cursor = to.as_ref();
            while let Some((id, group)) = cursor.and_then(|id| live.get_key_value(id)).filter(|(id, _)| !path.iter().any(|known| &known.id == *id)) {
                path.push(record((id, group)));
                cursor = group.parent_id.as_ref();
            }
            let effective = resolve_with_path(&HostRecord { id: id.clone(), scope: self.scope.clone(), payload: host.clone() }, &path).map_err(|_| invalid())?;
            let mut moved = effective.payload;
            if to.is_some() {
                moved.inherit.retain(|field| {
                    effective.inherited_from.get(field.as_str()).is_none_or(|from| !gone.iter().any(|(id, _)| id == from))
                });
                moved.group_id.clone_from(&to);
            } else {
                moved = materialize(&moved);
            }
            self.settled.push(Settled::Moved {
                record: Record::Host,
                name: moved.alias.clone(),
                group: gone.first().map_or_else(String::new, |(_, group)| group.name.clone()),
                to: name(to.as_ref()),
            });
            self.write(RecordKind::Host, &id, &Data::Host(moved))?;
        }
        for (id, group) in &live {
            let Some(parent) = group.parent_id.as_ref().filter(|parent| !live.contains_key(*parent) && self.deleted(parent)) else {
                continue;
            };
            if !self.last_here([self.written(RecordKind::Group, id)?, self.written(RecordKind::Group, parent)?]) {
                continue;
            }
            let (gone, to) = self.above(&live, parent);
            let mut moved = group.clone();
            moved.parent_id.clone_from(&to);
            for (_, above) in &gone {
                macro_rules! keep {
                    ($($field:ident),+) => { $(if moved.defaults.$field.is_none() { moved.defaults.$field.clone_from(&above.defaults.$field); })+ };
                }
                keep!(port, user, authentication, jump, keepalive_secs, keepalive_max_missed, connect_timeout_secs);
            }
            self.settled.push(Settled::Moved {
                record: Record::Group,
                name: moved.name.clone(),
                group: gone.first().map_or_else(String::new, |(_, group)| group.name.clone()),
                to: name(to.as_ref()),
            });
            self.write(RecordKind::Group, id, &Data::Group(moved))?;
        }
        Ok(())
    }

    /// Groups moved into each other: the last move of the loop is undone.
    fn undo_loops(&mut self) -> Result<(), AppError> {
        let mut live = self.groups()?;
        let mut checked = BTreeSet::new();
        for start in live.keys().cloned().collect::<Vec<_>>() {
            let members = loop_from(&live, &start);
            if members.is_empty() || !checked.insert(members.iter().min().cloned()) {
                continue;
            }
            let mut last: Option<(Written, String)> = None;
            for id in &members {
                if let Some(written) = self.written(RecordKind::Group, id)? {
                    last = last.max(Some((written, id.clone())));
                }
            }
            let Some((_, id)) = last.filter(|(written, _)| written.here) else {
                continue;
            };
            let group = live[&id].clone();
            let into = group.parent_id.as_ref().and_then(|id| live.get(id)).map_or_else(String::new, |group| group.name.clone());
            // Back where it was, unless that is in the loop too.
            let earlier = self.synced(&id).and_then(|synced| synced.parent_id).and_then(|parent| self.above(&live, &parent).1);
            let mut moved = group;
            moved.parent_id = earlier.filter(|parent| !members.contains(parent) && !reaches(&live, parent, &id));
            let to = moved.parent_id.as_ref().and_then(|id| live.get(id)).map(|group| group.name.clone());
            self.settled.push(Settled::MoveUndone { name: moved.name.clone(), into, to });
            self.write(RecordKind::Group, &id, &Data::Group(moved.clone()))?;
            live.insert(id, moved);
        }
        Ok(())
    }

    /// Two hosts with one alias, or two groups with one name in one place: the first keeps it, every later one gets a number.
    fn number_names(&mut self) -> Result<(), AppError> {
        let hosts = self.hosts()?;
        let mut taken: BTreeSet<String> = hosts.iter().map(|(_, host)| host.alias.clone()).collect();
        for (id, position) in self.repeated(RecordKind::Host, hosts.iter().map(|(id, host)| (id, host.alias.as_str())))? {
            let mut host = hosts.iter().find(|(known, _)| *known == id).ok_or_else(invalid)?.1.clone();
            let from = std::mem::take(&mut host.alias);
            host.alias = numbered(&from, position, &taken, |base, n| format!("{base}-{n}"));
            taken.insert(host.alias.clone());
            self.settled.push(Settled::Renamed { record: Record::Host, from, to: host.alias.clone() });
            self.write(RecordKind::Host, &id, &Data::Host(host))?;
        }
        let groups = self.groups()?;
        let parents: BTreeSet<_> = groups.values().map(|group| group.parent_id.clone()).collect();
        for parent in parents {
            let beside = || groups.iter().filter(|(_, group)| group.parent_id == parent);
            let mut taken: BTreeSet<String> = beside().map(|(_, group)| group.name.clone()).collect();
            for (id, position) in self.repeated(RecordKind::Group, beside().map(|(id, group)| (id, group.name.as_str())))? {
                let mut group = groups[&id].clone();
                let from = std::mem::take(&mut group.name);
                group.name = numbered(&from, position, &taken, |base, n| format!("{base} ({n})"));
                taken.insert(group.name.clone());
                self.settled.push(Settled::Renamed { record: Record::Group, from, to: group.name.clone() });
                self.write(RecordKind::Group, &id, &Data::Group(group))?;
            }
        }
        Ok(())
    }
    /// The records of `named` this device has to rename, each with its place among the ones of its name: the second is 2.
    fn repeated<'b>(&self, kind: RecordKind, named: impl Iterator<Item = (&'b String, &'b str)>) -> Result<Vec<(String, usize)>, AppError> {
        let mut by_name: BTreeMap<&str, Vec<(Written, &String)>> = BTreeMap::new();
        for (id, name) in named {
            by_name.entry(name).or_default().push((self.written(kind, id)?.unwrap_or(Written { at: u64::MAX, here: true }), id));
        }
        Ok(by_name
            .into_values()
            .flat_map(|mut records| {
                records.sort();
                records.into_iter().enumerate().skip(1)
            })
            .filter(|(_, (written, _))| written.here)
            .map(|(index, (_, id))| (id.clone(), index + 1))
            .collect())
    }
}

/// The groups of the loop `start` is part of; empty when its parents end.
fn loop_from(live: &BTreeMap<String, GroupPayload>, start: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::from([start.to_owned()]);
    let mut cursor = live[start].parent_id.as_ref();
    while let Some(id) = cursor.filter(|id| live.contains_key(*id)) {
        if id == start {
            return seen;
        }
        if !seen.insert(id.clone()) {
            break;
        }
        cursor = live[id].parent_id.as_ref();
    }
    BTreeSet::new()
}
/// Whether `to` is `from` or a group above it.
fn reaches(live: &BTreeMap<String, GroupPayload>, from: &str, to: &str) -> bool {
    let (mut seen, mut cursor) = (BTreeSet::new(), Some(from));
    while let Some(id) = cursor.filter(|id| seen.insert(id.to_owned())) {
        if id == to {
            return true;
        }
        cursor = live.get(id).and_then(|group| group.parent_id.as_deref());
    }
    false
}
/// `name` with the first number from `from` on that gives a name not `taken`, cut where it would be too long.
fn numbered(name: &str, from: usize, taken: &BTreeSet<String>, with: impl Fn(&str, usize) -> String) -> String {
    (from..)
        .map(|n| {
            let over = with("", n).chars().count() + name.chars().count();
            let kept: String = name.chars().take(name.chars().count() - over.saturating_sub(NAME_CHARS)).collect();
            with(kept.trim_end(), n)
        })
        .find(|name| !taken.contains(name))
        .expect("a number is always left")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_the_first_one_free_and_keeps_the_name_within_its_length() {
        let taken = |names: &[&str]| names.iter().map(ToString::to_string).collect::<BTreeSet<_>>();
        let alias = |name: &str, from, names: &[&str]| numbered(name, from, &taken(names), |base, n| format!("{base}-{n}"));
        assert_eq!(alias("web-1", 2, &["web-1"]), "web-1-2");
        assert_eq!(alias("web-1", 2, &["web-1", "web-1-2"]), "web-1-3");
        assert_eq!(alias("web-1", 3, &["web-1"]), "web-1-3", "the third of a name does not take the second's number");
        let long = "a".repeat(NAME_CHARS);
        assert_eq!(alias(&long, 2, &[&long]), format!("{}-2", "a".repeat(NAME_CHARS - 2)));
        let group = format!("{} b", "組".repeat(NAME_CHARS - 2));
        let name = numbered(&group, 2, &taken(&[&group]), |base, n| format!("{base} ({n})"));
        assert_eq!(name, format!("{} (2)", "組".repeat(NAME_CHARS - 4)));
        assert!(name.chars().count() <= NAME_CHARS);
    }

    #[test]
    fn a_loop_is_found_from_its_members_alone() {
        let group = |parent: Option<&str>| GroupPayload { schema: 1, name: "team".into(), parent_id: parent.map(Into::into), defaults: Default::default() };
        let live = BTreeMap::from([
            ("a".to_owned(), group(Some("b"))),
            ("b".to_owned(), group(Some("c"))),
            ("c".to_owned(), group(Some("a"))),
            ("below".to_owned(), group(Some("a"))),
            ("top".to_owned(), group(None)),
            ("itself".to_owned(), group(Some("itself"))),
        ]);
        let members = |ids: &[&str]| ids.iter().map(ToString::to_string).collect::<BTreeSet<_>>();
        for start in ["a", "b", "c"] {
            assert_eq!(loop_from(&live, start), members(&["a", "b", "c"]));
        }
        assert_eq!(loop_from(&live, "itself"), members(&["itself"]));
        assert!(loop_from(&live, "below").is_empty() && loop_from(&live, "top").is_empty());
        assert!(reaches(&live, "below", "c") && !reaches(&live, "top", "a"));
    }
}
