use super::*;
use serde_json::json;

const GROUP: &str = "00000000000000b1";
const OTHER_GROUP: &str = "00000000000000b2";

fn saved(value: serde_json::Value) -> HostPayload {
    let mut host = json!({"schema":2,"alias":"web-1","hostname":"web-1.invalid","port":22,"user":"frank","auth":"password"});
    host.as_object_mut().unwrap().extend(value.as_object().unwrap().clone());
    serde_json::from_value(host).unwrap()
}
fn with(host: &HostPayload, change: impl FnOnce(&mut HostPayload)) -> HostPayload {
    let mut host = host.clone();
    change(&mut host);
    host
}
fn pin(key: &str, device: &str, at: u64) -> StoredHostKey {
    StoredHostKey { algorithm: "ssh-ed25519".into(), public_key: key.into(), fingerprint: format!("SHA256:{key}"), pinned_at_ms: at, pinned_by_device_id: device.into() }
}
/// Both ways round: which device merges must not change what a collision-free merge gives.
fn merged(common: &HostPayload, one: &HostPayload, two: &HostPayload) -> HostPayload {
    let (a, b) = (host(Some(common), one, two, None), host(Some(common), two, one, None));
    assert_eq!((a.collisions.as_slice(), b.collisions.as_slice()), (&[][..], &[][..]));
    assert_eq!(a.value, b.value);
    a.value
}

#[test]
fn different_settings_of_one_host_are_both_kept() {
    let common = saved(json!({}));
    let one = with(&common, |h| { h.port = 2201; h.tags = vec!["prod".into()]; });
    let two = with(&common, |h| { h.notes = "rack 4".into(); h.user = "ops".into(); });
    assert_eq!(merged(&common, &one, &two), with(&one, |h| { h.notes = "rack 4".into(); h.user = "ops".into(); }));
}

#[test]
fn one_setting_changed_to_different_values_collides_and_the_rest_still_merges() {
    let common = saved(json!({}));
    let one = with(&common, |h| { h.user = "ops".into(); h.notes = "rack 4".into(); });
    let two = with(&common, |h| { h.user = "root".into(); h.tags = vec!["prod".into()]; });
    assert_eq!(host(Some(&common), &one, &two, None).collisions, ["user"]);
    let expected = |user: &str| with(&common, |h| { h.user = user.into(); h.notes = "rack 4".into(); h.tags = vec!["prod".into()]; });
    assert_eq!(host(Some(&common), &one, &two, Some(Side::Local)).value, expected("ops"));
    assert_eq!(host(Some(&common), &one, &two, Some(Side::Remote)).value, expected("root"));
}

#[test]
fn the_same_change_on_both_devices_does_not_collide() {
    let common = saved(json!({}));
    let one = with(&common, |h| h.port = 2201);
    assert_eq!(merged(&common, &one, &with(&one, |h| h.notes = "rack 4".into())).port, 2201);
}

#[test]
fn an_address_and_a_port_are_never_taken_from_different_devices() {
    let common = saved(json!({}));
    let one = with(&common, |h| h.hostname = "web-2.invalid".into());
    let two = with(&common, |h| h.port = 2201);
    let merged = host(Some(&common), &one, &two, None);
    assert_eq!(merged.collisions, ["endpoint"]);
    for (side, chosen) in [(Side::Local, &one), (Side::Remote, &two)] {
        let value = host(Some(&common), &one, &two, Some(side)).value;
        assert_eq!((&value.hostname, value.port), (&chosen.hostname, chosen.port));
    }
}

#[test]
fn a_sign_in_method_and_its_key_are_never_taken_from_different_devices() {
    let common = saved(json!({"auth":"key","key_id":"1".repeat(32)}));
    let one = with(&common, |h| { h.auth = AuthKind::Password; h.key_id = None; });
    let two = with(&common, |h| h.key_id = Some("2".repeat(32)));
    assert_eq!(host(Some(&common), &one, &two, None).collisions, ["authentication"]);
    let value = host(Some(&common), &one, &two, Some(Side::Remote)).value;
    assert_eq!((value.auth, value.key_id), (AuthKind::Key, Some("2".repeat(32))));
}

#[test]
fn a_change_of_group_joins_a_change_of_another_setting() {
    let common = saved(json!({}));
    let one = with(&common, |h| { h.schema = GROUPED_HOST_SCHEMA; h.group_id = Some(GROUP.into()); h.inherit = vec![InheritedField::User]; });
    let two = with(&common, |h| h.notes = "rack 4".into());
    let value = merged(&common, &one, &two);
    assert_eq!((value.schema, value.group_id.as_deref(), value.inherit.as_slice(), value.notes.as_str()), (GROUPED_HOST_SCHEMA, Some(GROUP), &[InheritedField::User][..], "rack 4"));
}

#[test]
fn an_inherited_setting_is_compared_as_inherited_and_not_by_the_value_it_carries() {
    let common = saved(json!({"schema":3,"group_id":GROUP,"inherit":["port","user"]}));
    // The value under an inherited setting says nothing: a device may have written another one there.
    let one = with(&common, |h| { h.user = "stale".into(); h.notes = "rack 4".into(); });
    let two = with(&common, |h| { h.user = "older".into(); h.inherit = vec![InheritedField::User]; h.port = 2201; });
    let value = merged_fields(&common, &one, &two);
    assert_eq!((value.inherit.as_slice(), value.port, value.notes.as_str()), (&[InheritedField::User][..], 2201, "rack 4"));
    // One device gave the setting a value of its own, the other left it inherited: the change is kept.
    let own = with(&common, |h| { h.inherit = vec![InheritedField::Port]; h.user = "ops".into(); });
    let value = merged_fields(&common, &own, &with(&common, |h| h.notes = "rack 4".into()));
    assert_eq!((value.inherit.as_slice(), value.user.as_str()), (&[InheritedField::Port][..], "ops"));
}
/// As `merged`, without comparing the values inherited settings carry.
fn merged_fields(common: &HostPayload, one: &HostPayload, two: &HostPayload) -> HostPayload {
    let (a, b) = (host(Some(common), one, two, None), host(Some(common), two, one, None));
    assert!(a.collisions.is_empty() && b.collisions.is_empty());
    assert_eq!((&a.value.inherit, a.value.port, &a.value.notes), (&b.value.inherit, b.value.port, &b.value.notes));
    a.value
}

#[test]
fn two_different_groups_for_one_host_collide() {
    let common = saved(json!({}));
    let into = |group: &str| with(&common, |h| { h.schema = GROUPED_HOST_SCHEMA; h.group_id = Some(group.into()); });
    let merged = host(Some(&common), &into(GROUP), &into(OTHER_GROUP), None);
    assert_eq!(merged.collisions, ["group"]);
    assert_eq!(host(Some(&common), &into(GROUP), &into(OTHER_GROUP), Some(Side::Remote)).value, into(OTHER_GROUP));
}

#[test]
fn leaving_the_group_on_one_device_drops_its_schema_with_it() {
    let common = saved(json!({"schema":3,"group_id":GROUP,"inherit":["user"]}));
    let left = with(&common, |h| { h.schema = 2; h.group_id = None; h.inherit.clear(); h.user = "from-group".into(); });
    let value = merged(&common, &left, &with(&common, |h| h.notes = "rack 4".into()));
    assert_eq!((value.schema, value.group_id, value.inherit.len(), value.user.as_str(), value.notes.as_str()), (2, None, 0, "from-group", "rack 4"));
}

#[test]
fn the_same_server_key_approved_on_both_devices_is_no_difference() {
    let common = saved(json!({}));
    let one = with(&common, |h| h.host_key = Some(pin("AAAA", "device-a", 10)));
    let two = with(&common, |h| { h.host_key = Some(pin("AAAA", "device-b", 20)); h.notes = "rack 4".into(); });
    for (local, remote) in [(&one, &two), (&two, &one)] {
        let merged = host(Some(&common), local, remote, None);
        assert!(merged.collisions.is_empty());
        assert_eq!(merged.value.host_key, remote.host_key, "the synced approval stays, so nothing is written for it");
        assert_eq!(merged.value.notes, "rack 4");
    }
}

#[test]
fn different_server_keys_approved_for_one_address_collide() {
    let common = saved(json!({}));
    let one = with(&common, |h| h.host_key = Some(pin("AAAA", "device-a", 10)));
    let two = with(&common, |h| h.host_key = Some(pin("BBBB", "device-b", 20)));
    assert_eq!(host(Some(&common), &one, &two, None).collisions, ["host_key"]);
    assert_eq!(host(Some(&common), &one, &two, Some(Side::Local)).value.host_key, one.host_key);
}

#[test]
fn a_server_key_stays_with_the_address_it_was_approved_for() {
    let common = saved(json!({"host_key":pin("AAAA", "device-a", 5)}));
    // One device moved the host to another address, which drops its key; the other only approved the old address again.
    let moved = with(&common, |h| { h.hostname = "web-2.invalid".into(); h.host_key = None; });
    let approved = with(&common, |h| h.host_key = Some(pin("CCCC", "device-b", 30)));
    let value = merged(&common, &moved, &approved);
    assert_eq!((value.hostname.as_str(), value.host_key), ("web-2.invalid", None));
    // A key approved for the new address comes with it.
    let approved_there = with(&moved, |h| h.host_key = Some(pin("DDDD", "device-a", 40)));
    let value = merged(&common, &approved_there, &with(&common, |h| h.notes = "rack 4".into()));
    assert_eq!((value.host_key.unwrap().public_key.as_str(), value.notes.as_str()), ("DDDD", "rack 4"));
}

#[test]
fn an_unknown_common_version_merges_nothing_that_differs() {
    let common = saved(json!({}));
    let one = with(&common, |h| h.port = 2201);
    assert_eq!(host(None, &one, &with(&one, |h| h.notes = "rack 4".into()), None).collisions, ["notes"]);
}

fn team(value: serde_json::Value) -> GroupPayload {
    let mut group = json!({"schema":1,"name":"team"});
    group.as_object_mut().unwrap().extend(value.as_object().unwrap().clone());
    serde_json::from_value(group).unwrap()
}

#[test]
fn a_renamed_group_keeps_the_defaults_and_parent_another_device_gave_it() {
    let common = team(json!({"defaults":{"user":"frank","port":22}}));
    let one = team(json!({"name":"crew","defaults":{"user":"frank","port":2201}}));
    let two = team(json!({"parent_id":GROUP,"defaults":{"port":22,"keepalive_secs":10}}));
    let expected = team(json!({"name":"crew","parent_id":GROUP,"defaults":{"port":2201,"keepalive_secs":10}}));
    assert_eq!(group(Some(&common), &one, &two, None), Merged { value: expected.clone(), collisions: vec![] });
    assert_eq!(group(Some(&common), &two, &one, None), Merged { value: expected, collisions: vec![] });
}

#[test]
fn a_group_setting_changed_to_different_values_collides_alone() {
    let common = team(json!({}));
    let one = team(json!({"name":"crew","defaults":{"user":"ops"}}));
    let two = team(json!({"name":"squad","defaults":{"port":2201}}));
    assert_eq!(group(Some(&common), &one, &two, None).collisions, ["name"]);
    assert_eq!(group(Some(&common), &one, &two, Some(Side::Remote)).value, team(json!({"name":"squad","defaults":{"user":"ops","port":2201}})));
}

#[test]
fn only_an_approved_key_or_a_deleted_group_is_an_automatic_change() {
    let common = saved(json!({"schema":3,"group_id":GROUP,"inherit":["user","port"]}));
    assert!(only_automatic(&common, &common, false));
    assert!(only_automatic(&common, &with(&common, |h| h.host_key = Some(pin("AAAA", "device-a", 10))), false));
    // What deleting the group leaves: every inherited setting as a value of the host.
    let left = with(&common, |h| { h.schema = 2; h.group_id = None; h.inherit.clear(); h.user = "from-group".into(); h.port = 2222; });
    assert!(only_automatic(&common, &left, true));
    assert!(!only_automatic(&common, &left, false), "the person took the host out of a group that is still there");
    assert!(!only_automatic(&common, &with(&left, |h| h.notes = "rack 4".into()), true));
    assert!(!only_automatic(&common, &with(&left, |h| h.keepalive_secs = 5), true));
    assert!(!only_automatic(&common, &with(&common, |h| h.notes = "rack 4".into()), true));
    assert!(!only_automatic(&common, &with(&common, |h| h.group_id = Some(OTHER_GROUP.into())), true));
    assert!(!only_automatic(&common, &with(&common, |h| { h.inherit = vec![InheritedField::User]; h.port = 2201; }), true));
}

#[test]
fn a_setting_made_inherited_while_the_host_left_its_group_keeps_the_value_it_left_with() {
    let common = saved(json!({"schema":3,"group_id":GROUP,"inherit":["user"],"port":2201}));
    let left = with(&common, |h| { h.schema = 2; h.group_id = None; h.inherit.clear(); h.user = "from-group".into(); });
    let inherits = with(&common, |h| h.inherit = vec![InheritedField::Port, InheritedField::User]);
    let value = merged(&common, &left, &inherits);
    assert_eq!((value.schema, value.group_id, value.inherit.len(), value.port, value.user.as_str()), (2, None, 0, 2201, "from-group"));
}
