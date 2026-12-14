//! The three-way rule of a Host or Group conflict. Pure: no state, keys or I/O; the caller reads the three versions and applies
//! what `host` or `group` returns.
//!
//! Two devices that changed different settings of the same record both keep their change. Settings that only make sense together
//! are one unit, so a merged host never joins one device's address with the other's port, or one's sign-in method with the other's
//! key. A setting that is inherited from the group is compared as inherited: the value the record still carries for it does not count.
use super::catalog_merge::Side;
use crate::sync::records_v3::{AuthKind, GroupPayload, HostPayload, InheritedField, StoredHostKey, GROUPED_HOST_SCHEMA};

/// A record merged from both devices' versions.
#[derive(Debug, PartialEq)]
pub struct Merged<T> {
    pub value: T,
    /// The settings both devices changed to different values. With a side given, the value holds that side's.
    pub collisions: Vec<&'static str>,
}

/// The settings a host can inherit from its group, under the name a collision carries.
const INHERITABLE: [(InheritedField, &str); 6] = [
    (InheritedField::User, "user"),
    (InheritedField::Authentication, "authentication"),
    (InheritedField::Jump, "jump"),
    (InheritedField::KeepaliveSecs, "keepalive_secs"),
    (InheritedField::KeepaliveMaxMissed, "keepalive_max_missed"),
    (InheritedField::ConnectTimeoutSecs, "connect_timeout_secs"),
];

/// The rule for one setting: whose value the merge takes. Equal values are the synced one's, so nothing is written for them.
struct Rule {
    side: Option<Side>,
    collisions: Vec<&'static str>,
}
impl Rule {
    fn pick<T: PartialEq>(&mut self, name: &'static str, common: Option<T>, local: T, remote: T) -> Side {
        if local == remote || common.as_ref() == Some(&local) {
            return Side::Remote;
        }
        if common.as_ref() == Some(&remote) {
            return Side::Local;
        }
        match self.side {
            Some(side) => side,
            None => {
                self.collisions.push(name);
                Side::Remote
            }
        }
    }
}

/// What an inheritable setting says: `None` when the group decides it.
#[derive(PartialEq)]
enum Own<'a> {
    Port(u16),
    User(&'a str),
    Authentication(AuthKind, Option<&'a str>),
    Jump(&'a [String]),
    Number(u32),
}
fn own(host: &HostPayload, field: InheritedField) -> Option<Own<'_>> {
    (!host.inherit.contains(&field)).then(|| match field {
        InheritedField::Port => Own::Port(host.port),
        InheritedField::User => Own::User(&host.user),
        InheritedField::Authentication => Own::Authentication(host.auth, host.key_id.as_deref()),
        InheritedField::Jump => Own::Jump(&host.jump),
        InheritedField::KeepaliveSecs => Own::Number(host.keepalive_secs),
        InheritedField::KeepaliveMaxMissed => Own::Number(host.keepalive_max_missed),
        InheritedField::ConnectTimeoutSecs => Own::Number(host.connect_timeout_secs),
    })
}
/// Gives `to` the setting `field` as `from` has it, inherited or of its own.
fn carry(field: InheritedField, from: &HostPayload, to: &mut HostPayload) {
    match field {
        InheritedField::Port => to.port = from.port,
        InheritedField::User => to.user.clone_from(&from.user),
        InheritedField::Authentication => {
            to.auth = from.auth;
            to.key_id.clone_from(&from.key_id);
        }
        InheritedField::Jump => to.jump.clone_from(&from.jump),
        InheritedField::KeepaliveSecs => to.keepalive_secs = from.keepalive_secs,
        InheritedField::KeepaliveMaxMissed => to.keepalive_max_missed = from.keepalive_max_missed,
        InheritedField::ConnectTimeoutSecs => to.connect_timeout_secs = from.connect_timeout_secs,
    }
    let inherited = from.inherit.contains(&field);
    if inherited != to.inherit.contains(&field) {
        to.inherit.retain(|known| *known != field);
        if inherited {
            to.inherit.push(field);
        }
        to.inherit.sort();
    }
}
fn endpoint(host: &HostPayload) -> (&str, Option<Own<'_>>) {
    (&host.hostname, own(host, InheritedField::Port))
}
/// What identifies an approved server key: not when, or on which device, it was approved.
fn approved(pin: Option<&StoredHostKey>) -> Option<(&str, &str)> {
    pin.map(|pin| (pin.algorithm.as_str(), pin.public_key.as_str()))
}

/// Merges a host both devices changed since `common`. `common` is `None` when that version is unknown: every difference collides.
pub fn host(common: Option<&HostPayload>, local: &HostPayload, remote: &HostPayload, side: Option<Side>) -> Merged<HostPayload> {
    let mut rule = Rule { side, collisions: vec![] };
    let mut value = remote.clone();
    macro_rules! field {
        ($name:literal, $($field:ident),+) => {
            if rule.pick($name, common.map(|host| ($(&host.$field),+)), ($(&local.$field),+), ($(&remote.$field),+)) == Side::Local {
                $(value.$field.clone_from(&local.$field);)+
            }
        };
    }
    field!("alias", alias);
    field!("group", group_id);
    if rule.pick("endpoint", common.map(endpoint), endpoint(local), endpoint(remote)) == Side::Local {
        value.hostname.clone_from(&local.hostname);
        carry(InheritedField::Port, local, &mut value);
    }
    for (field, name) in INHERITABLE {
        if rule.pick(name, common.map(|host| own(host, field)), own(local, field), own(remote, field)) == Side::Local {
            carry(field, local, &mut value);
        }
    }
    field!("tags", tags);
    field!("notes", notes);
    field!("imported", imported);
    // An approved key belongs to the address it was approved for, so it goes where the address came from.
    value.host_key = if endpoint(local) == endpoint(remote) {
        let common = common.map(|host| approved(host.host_key.as_ref().filter(|_| endpoint(host) == endpoint(local))));
        match rule.pick("host_key", common, approved(local.host_key.as_ref()), approved(remote.host_key.as_ref())) {
            Side::Local => local.host_key.clone(),
            Side::Remote => remote.host_key.clone(),
        }
    } else if endpoint(&value) == endpoint(local) {
        local.host_key.clone()
    } else {
        remote.host_key.clone()
    };
    if value.group_id.is_none() {
        // The device that took the host out of its group gave it the group's settings; one the other device made inherited since
        // has no group to come from.
        let outside = if remote.group_id.is_none() { remote } else { local };
        for field in value.inherit.clone() {
            if !outside.inherit.contains(&field) {
                carry(field, outside, &mut value);
            }
        }
    }
    value.schema = match value.group_id.is_some() || !value.inherit.is_empty() {
        true => GROUPED_HOST_SCHEMA,
        false if rule.pick("schema", common.map(|host| host.schema), local.schema, remote.schema) == Side::Local => local.schema,
        false => remote.schema,
    };
    Merged { value, collisions: rule.collisions }
}

/// Merges a group both devices changed since `common`, as `host` does.
pub fn group(common: Option<&GroupPayload>, local: &GroupPayload, remote: &GroupPayload, side: Option<Side>) -> Merged<GroupPayload> {
    let mut rule = Rule { side, collisions: vec![] };
    let mut value = remote.clone();
    macro_rules! field {
        ($name:literal, $($path:ident).+) => {
            if rule.pick($name, common.map(|group| &group.$($path).+), &local.$($path).+, &remote.$($path).+) == Side::Local {
                value.$($path).+.clone_from(&local.$($path).+);
            }
        };
    }
    field!("name", name);
    field!("group", parent_id);
    field!("port", defaults.port);
    field!("user", defaults.user);
    field!("authentication", defaults.authentication);
    field!("jump", defaults.jump);
    field!("keepalive_secs", defaults.keepalive_secs);
    field!("keepalive_max_missed", defaults.keepalive_max_missed);
    field!("connect_timeout_secs", defaults.connect_timeout_secs);
    Merged { value, collisions: rule.collisions }
}

/// Whether `edited` differs from `common` only by what a device records by itself: the server key it approved, or, when that group
/// was deleted (`group_deleted`), the host having left its group with the group's settings as its own. Such a change does not keep a
/// host that another device deleted.
pub fn only_automatic(common: &HostPayload, edited: &HostPayload, group_deleted: bool) -> bool {
    let left = group_deleted && common.group_id.is_some() && edited.group_id.is_none() && edited.inherit.is_empty();
    let same = |field| own(common, field) == own(edited, field) || left && common.inherit.contains(&field);
    (left || common.group_id == edited.group_id)
        && (&common.alias, &common.hostname, &common.tags, &common.notes, &common.imported)
            == (&edited.alias, &edited.hostname, &edited.tags, &edited.notes, &edited.imported)
        && same(InheritedField::Port)
        && INHERITABLE.iter().all(|(field, _)| same(*field))
}

#[cfg(test)]
#[path = "public_merge_tests.rs"]
mod tests;
