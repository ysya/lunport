//! Changes a device made and the server has not taken yet, when another device joins the account or deletes a record meanwhile: each
//! reaches every device, and none waits for good.
use super::*;
use crate::sync::{
    central::conflicts::{self, Choice},
    record_groups as groups,
    records_v3::SyncStateV3,
};

pub(super) const H1: &str = "00000000000000a1";
pub(super) const H2: &str = "00000000000000a2";

pub(super) fn state(d: &TestDevice) -> SyncStateV3 {
    record_runtime::snapshot(&d.env()).unwrap().0
}
pub(super) fn edit(d: &TestDevice, change: impl Fn(&SyncStateV3, u64) -> Result<SyncStateV3, repo::RepositoryError>) {
    d.clock.advance(1000);
    crate::sync::record_commands::edit_records(&d.env(), |s, now| change(s, now).map_err(|e| crate::error::AppError::Other(e.to_string()))).unwrap();
}
pub(super) fn add_host(d: &TestDevice, id: &str, alias: &str) {
    let host: HostPayload =
        serde_json::from_value(json!({"schema":2,"alias":alias,"hostname":format!("{alias}.invalid"),"user":"fixture","port":22,"auth":"password"})).unwrap();
    edit(d, |s, now| repo::create_host(s, id, HostScope::Local, host.clone(), now));
}
pub(super) fn note(d: &TestDevice, id: &str, notes: &str) {
    edit(d, |s, now| {
        let host = repo::get_host(s, id)?;
        let mut payload = host.host.payload.clone();
        payload.notes = notes.into();
        repo::update_host(s, id, &host.revision, payload, now)
    });
}
/// As the app deletes a host: its route goes with it.
pub(super) fn remove_host(d: &TestDevice, id: &str) {
    d.clock.advance(1000);
    crate::sync::record_commands::edit_records(&d.env(), |s, now| {
        crate::sync::record_commands::delete_host_with_route(s, id, &repo::get_host(s, id).unwrap().revision, now)
    })
    .unwrap();
}
/// Saves `value` as the password of host `id`, or removes the one it has.
pub(super) fn set_password(d: &TestDevice, id: &str, value: Option<&str>) {
    let (s, generation) = record_runtime::snapshot(&d.env()).unwrap();
    let invocation = central_local::invocation(&s).map(|i| i.with_generation(generation));
    passwords::change(&d.env(), id, &repo::get_host(&s, id).unwrap().revision, generation, invocation.as_ref(), value).unwrap();
}
pub(super) fn password(d: &TestDevice, id: &str) -> Option<String> {
    passwords::read(&d.env(), id).unwrap().map(|value| value.to_string())
}
pub(super) fn add_key(d: &TestDevice, name: &str) -> (String, String) {
    let text = crate::vault::generate::generate(crate::vault::generate::KeyAlgorithm::Ed25519, "frank@laptop", None).unwrap().to_string();
    let (s, generation) = record_runtime::snapshot(&d.env()).unwrap();
    let invocation = central_local::invocation(&s).map(|i| i.with_generation(generation));
    let private = Zeroizing::new(text.clone());
    let key = crate::sync::record_keys::import_local_scoped(&d.env(), name, private, crate::vault::store::EntryOrigin::Imported, invocation.as_ref()).unwrap();
    (key.public.fingerprint, text)
}
pub(super) fn private_key(d: &TestDevice, fingerprint: &str) -> Option<String> {
    let key = state(d).local.keys.into_values().find(|key| key.public.fingerprint == fingerprint)?;
    let vault = crate::vault::store::read_vault(&crate::vault::store::vault_path(&d.env().state_path), &d.keychain).unwrap();
    vault.get(&key.vault_id).unwrap().map(|entry| entry.private_key.clone())
}
pub(super) fn remove_key(d: &TestDevice, fingerprint: &str) {
    let (s, generation) = record_runtime::snapshot(&d.env()).unwrap();
    let invocation = central_local::invocation(&s).map(|i| i.with_generation(generation));
    let snapshot = repo::snapshot(&s).unwrap();
    let reviewed = groups::deletion_snapshot_token(&snapshot).unwrap();
    let (id, public) = snapshot.keys.into_iter().find_map(|key| Some((key.id, key.public.filter(|public| public.fingerprint == fingerprint)?))).unwrap();
    crate::sync::record_keys::delete_scoped(&d.env(), &id, &public, &reviewed, true, generation, invocation.as_ref()).unwrap();
}
/// Nothing waits on any of `devices` and nothing asks for a choice.
pub(super) fn at_rest(devices: &[&TestDevice]) {
    for d in devices {
        let status = controller::status(&d.env()).unwrap();
        assert_eq!((status.pending, status.conflicts, status.can_sync), (0, 0, true), "{:?}", status.error);
    }
}

/// `change` on one device that has not synced since, then another device joins the account: `check` reads each of them.
fn changed_before_a_device_joins(change: impl Fn(&TestDevice), check: impl Fn(&TestDevice)) {
    let service = Service::automatic();
    super::super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        let (one, later) = (device("waiting-a"), device("waiting-b"));
        join(&service, &one);
        add_host(&one, H1, "one");
        settle(&one);
        change(&one);
        join(&service, &later);
        for d in [&one, &later, &one] {
            settle(d);
        }
        at_rest(&[&one, &later]);
        for d in [&one, &later] {
            check(d);
        }
    });
}
/// Two devices that hold the same library.
fn two_devices(run: impl Fn(&TestDevice, &TestDevice)) {
    let service = Service::automatic();
    super::super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        let (one, two) = (device("waiting-a"), device("waiting-b"));
        join(&service, &one);
        add_host(&one, H1, "one");
        settle(&one);
        join(&service, &two);
        settle(&one);
        settle(&two);
        run(&one, &two);
    });
}

#[test]
fn a_password_saved_before_a_device_joins_reaches_it() {
    changed_before_a_device_joins(
        |d| set_password(d, H1, Some(SSH_PASSWORD)),
        |d| assert_eq!(password(d, H1).as_deref(), Some(SSH_PASSWORD)),
    );
}

#[test]
fn a_private_key_added_before_a_device_joins_reaches_it() {
    let added = std::cell::RefCell::new(None);
    changed_before_a_device_joins(
        |d| *added.borrow_mut() = Some(add_key(d, "work")),
        |d| {
            let (fingerprint, text) = added.borrow().clone().unwrap();
            assert_eq!(private_key(d, &fingerprint), Some(text));
        },
    );
}

/// Changes a round was sending when the connection failed, before another device joined: the server takes them neither before nor, as
/// they were signed for the devices of then, after.
#[test]
fn changes_cut_off_while_they_were_sent_are_sent_again_after_another_device_joins() {
    let mut service = Service::automatic();
    super::super::super::api::with_test_transport(&service.origin.clone(), &service.server.url(), || {
        let (one, later) = (device("waiting-a"), device("waiting-b"));
        join(&service, &one);
        add_host(&one, H1, "one");
        add_host(&one, H2, "two");
        settle(&one);
        note(&one, H2, "rack 4");
        set_password(&one, H1, Some(SSH_PASSWORD));
        let records = mockito::Matcher::Regex("^/v1/vaults/[0-9a-f]{64}/records$".into());
        let cut = service.server.mock("POST", records).with_status(500).create();
        assert!(automatic::step(&one.env()).is_err());
        assert!(state(&one).local.central.unwrap().replica.unwrap().pending.values().all(|pending| pending.sent.is_some()));
        cut.remove();
        // The failure put the next round off; here the wait is over.
        one.env().runtime.core.lock().unwrap().central_poll.retry_at = None;
        join(&service, &later);
        for d in [&one, &later, &one] {
            settle(d);
        }
        at_rest(&[&one, &later]);
        for d in [&one, &later] {
            assert_eq!(repo::get_host(&state(d), H2).unwrap().host.payload.notes, "rack 4");
            assert_eq!(password(d, H1).as_deref(), Some(SSH_PASSWORD));
        }
    });
}

#[test]
fn a_host_added_with_its_password_keeps_it_on_every_device() {
    two_devices(|one, two| {
        add_host(one, H2, "two");
        set_password(one, H2, Some(SSH_PASSWORD));
        for d in [one, two, one, two] {
            settle(d);
        }
        at_rest(&[one, two]);
        for d in [one, two] {
            assert_eq!(password(d, H2).as_deref(), Some(SSH_PASSWORD));
        }
    });
}

#[test]
fn the_same_password_saved_on_both_devices_asks_nothing() {
    two_devices(|one, two| {
        for d in [one, two] {
            set_password(d, H1, Some(SSH_PASSWORD));
        }
        for d in [one, two, one] {
            settle(d);
        }
        at_rest(&[one, two]);
        for d in [one, two] {
            assert_eq!(password(d, H1).as_deref(), Some(SSH_PASSWORD));
        }
    });
}

#[test]
fn what_is_added_and_deleted_before_it_is_sent_leaves_nothing_waiting() {
    two_devices(|one, two| {
        add_host(one, H2, "two");
        set_password(one, H2, Some(SSH_PASSWORD));
        remove_host(one, H2);
        let (fingerprint, _) = add_key(one, "work");
        remove_key(one, &fingerprint);
        for d in [one, two, one] {
            settle(d);
        }
        at_rest(&[one, two]);
        for d in [one, two] {
            let library = repo::snapshot(&state(d)).unwrap();
            assert!(library.hosts.iter().all(|host| host.host.id != H2));
            assert!(library.keys.iter().all(|key| key.status == repo::KeyStatus::Deleted));
        }
    });
}

/// Settling a conflict first archives what this device has, the private part of every key included.
#[test]
fn a_conflict_can_be_settled_after_a_key_was_deleted() {
    two_devices(|one, two| {
        let (fingerprint, _) = add_key(one, "work");
        settle(one);
        settle(two);
        remove_key(one, &fingerprint);
        settle(one);
        settle(two);
        set_password(one, H1, Some("the first password"));
        set_password(two, H1, Some("the second password"));
        settle(one);
        settle(two);
        let found = conflicts::review(&two.env()).unwrap();
        assert_eq!((found.len(), found[0].kind.as_str()), (1, "password"));
        conflicts::resolve(&two.env(), &found[0].id, &found[0].token, Choice::Local, None).unwrap();
        settle(two);
        settle(one);
        at_rest(&[one, two]);
        for d in [one, two] {
            assert_eq!(password(d, H1).as_deref(), Some("the second password"));
        }
    });
}
