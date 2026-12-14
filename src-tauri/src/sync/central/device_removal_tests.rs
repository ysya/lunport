//! Removing a device from a library in use: the others change the encryption key, carry what they hold over to it, and go on.
use super::waiting_change::{add_host, add_key, at_rest, edit, note, password, private_key, remove_host, remove_key, set_password, state, H1, H2};
use super::*;
use crate::sync::{
    central::conflicts::{self, Choice},
    records_v3::SyncStateV3,
};

const H3: &str = "00000000000000a3";

fn id(d: &TestDevice) -> String {
    state(d).local.central.unwrap().control.device.id
}
/// `by` removes `target` from the account, as the device list does.
pub(super) fn remove(by: &TestDevice, target: &TestDevice) {
    let target = id(target);
    let registry = devices::registry(&by.env()).unwrap();
    let known = registry.devices.iter().find(|known| known.id == target).unwrap();
    let result = devices::revoke(&by.env(), &target, &registry.membership_head, &registry.authorization_epoch, &known.fingerprint).unwrap();
    assert!(result.access_revoked && result.rekey_pending);
}
/// `by` blocks `target` in the account's list of devices, after signing in again. No device has taken it out of the library yet.
fn block(service: &Service, by: &TestDevice, target: &TestDevice) {
    use crate::sync::central::{account_access, oidc::FreshLoginTokens};
    let target = id(target);
    let registry = account_access::registry(&by.env()).unwrap();
    let created_at_ms = registry.devices.iter().find(|known| known.id == target).unwrap().created_at_ms.clone();
    let selection = account_access::Selection { device: target, authorization_epoch: registry.authorization_epoch, created_at_ms };
    let prepared = account_access::prepare_revoke(&by.env(), selection).unwrap();
    *by.runtime.central_login.lock().unwrap() = Some(("synthetic-step-up".into(), None));
    let fresh = FreshLoginTokens::synthetic_for_test(LoginTokens {
        issuer: service.config.issuer.clone(),
        subject: "opaque".into(),
        nonce: Zeroizing::new("synthetic-fresh-nonce".into()),
        access: Zeroizing::new("synthetic-fresh-access".into()),
        refresh: Some(Zeroizing::new("synthetic-fresh-refresh".into())),
        expires_in: std::time::Duration::from_secs(300),
    });
    assert!(account_access::complete_revoke(&by.env(), prepared, fresh, "synthetic-step-up").unwrap().access_revoked);
}
/// Rounds on each of `devices` in turn until they hold one library and nothing waits.
fn meet(devices: &[&TestDevice]) {
    for _ in 0..2 {
        for d in devices {
            settle(d);
        }
    }
    at_rest(devices);
}
fn notes(d: &TestDevice, host: &str) -> String {
    repo::get_host(&state(d), host).unwrap().host.payload.notes.clone()
}
/// The passwords the library still holds.
fn live_passwords(d: &TestDevice) -> usize {
    let state = state(d);
    let replica = state.local.central.as_ref().unwrap().replica.as_ref().unwrap();
    let live = |base: &&crate::sync::central::replica::Base| base.version.envelope.header.kind == "password" && !base.version.envelope.header.deleted;
    replica.current.values().filter(live).count()
}
/// Three devices that hold the same library, with host `H1`.
fn three_devices(run: impl Fn(&Service, &TestDevice, &TestDevice, &TestDevice)) {
    let service = Service::automatic();
    super::super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        let (one, two, gone) = (device("removal-a"), device("removal-b"), device("removal-c"));
        join(&service, &one);
        add_host(&one, H1, "one");
        settle(&one);
        join(&service, &two);
        join(&service, &gone);
        meet(&[&one, &two, &gone]);
        run(&service, &one, &two, &gone);
    });
}

/// A round that fails, as when the connection is cut, and the wait after it over.
pub(super) fn cut_off(d: &TestDevice) {
    assert!(automatic::step(&d.env()).is_err());
    d.env().runtime.core.lock().unwrap().central_poll.retry_at = None;
}
/// The next push of `d` is cut off, after the server wrote it (`taken`) or before.
fn cut_off_push(service: &Service, d: &TestDevice, taken: bool) {
    {
        let mut server = service.state.lock().unwrap();
        server.lose_push_reply_once = taken;
        server.reject_push_once = !taken;
    }
    cut_off(d);
}
fn key_epoch(service: &Service) -> u64 {
    service.state.lock().unwrap().key_epoch
}

#[test]
fn the_devices_that_stay_keep_syncing_after_one_is_removed() {
    three_devices(|service, one, two, gone| {
        assert!(service.state.lock().unwrap().begun_rotations.is_empty(), "a device that joins changes no key");
        remove(two, gone);
        meet(&[two, one]);
        assert_eq!(key_epoch(service), 2);
        add_host(one, H2, "two");
        note(two, H1, "rack 4");
        meet(&[one, two]);
        for d in [one, two] {
            assert!(repo::get_host(&state(d), H2).is_ok());
            assert_eq!(notes(d, H1), "rack 4");
        }
        let _ = automatic::step(&gone.env());
        assert!(repo::get_host(&state(gone), H2).is_err());
        assert_eq!(notes(gone, H1), "");
    });
}

#[test]
fn a_device_that_was_removed_says_that_it_was_refused() {
    three_devices(|_, one, two, gone| {
        remove(two, gone);
        meet(&[two, one]);
        for _ in 0..2 {
            let _ = automatic::step(&gone.env());
            gone.env().runtime.core.lock().unwrap().central_poll.retry_at = None;
            let status = controller::status(&gone.env()).unwrap();
            let error = status.error.unwrap();
            assert!(error.starts_with("This device's cloud authorization was refused."), "{error}");
            assert!(!status.can_sync && status.needs_recovery);
        }
    });
}

#[test]
fn a_device_blocked_in_the_account_is_taken_out_by_whichever_device_syncs_first() {
    for other_first in [false, true] {
        three_devices(|service, one, two, gone| {
            note(one, H1, "rack 4");
            block(service, two, gone);
            meet(&if other_first { [one, two] } else { [two, one] });
            assert_eq!(key_epoch(service), 2);
            assert_eq!(notes(two, H1), "rack 4");
            add_host(two, H2, "two");
            meet(&[two, one]);
            assert!(repo::get_host(&state(one), H2).is_ok());
        });
    }
}

#[test]
fn a_removal_the_server_refused_is_done_by_a_later_round() {
    three_devices(|service, one, two, gone| {
        note(two, H1, "rack 4");
        let target = id(gone);
        let registry = devices::registry(&two.env()).unwrap();
        let known = registry.devices.iter().find(|known| known.id == target).unwrap();
        service.state.lock().unwrap().refuse_control_once = true;
        assert!(devices::revoke(&two.env(), &target, &registry.membership_head, &registry.authorization_epoch, &known.fingerprint).is_err());
        assert!(service.state.lock().unwrap().denied.is_empty());
        meet(&[two, one]);
        assert_eq!(service.state.lock().unwrap().denied, [target]);
        assert_eq!(key_epoch(service), 2);
        assert_eq!(notes(one, H1), "rack 4");
    });
}

#[test]
fn what_waited_on_either_device_arrives_after_a_removal() {
    three_devices(|_, one, two, gone| {
        add_host(one, H2, "two");
        set_password(one, H2, Some(SSH_PASSWORD));
        note(one, H1, "rack 4");
        let first = add_key(one, "work");
        add_host(two, H3, "three");
        set_password(two, H1, Some(SSH_PASSWORD));
        let second = add_key(two, "home");
        remove(two, gone);
        meet(&[two, one]);
        for d in [one, two] {
            assert_eq!(notes(d, H1), "rack 4");
            for host in [H1, H2] {
                assert_eq!(password(d, host).as_deref(), Some(SSH_PASSWORD));
            }
            assert!(repo::get_host(&state(d), H3).is_ok());
            for (fingerprint, text) in [&first, &second] {
                assert_eq!(private_key(d, fingerprint).as_ref(), Some(text));
            }
        }
        // What each device was given before the key changed is still the library's: it can be changed and deleted.
        set_password(one, H1, None);
        remove_key(one, &second.0);
        meet(&[one, two]);
        assert_eq!(password(two, H1), None);
    });
}

#[test]
fn a_device_that_was_away_during_two_removals_catches_up() {
    three_devices(|service, away, two, gone| {
        let later = device("removal-d");
        note(away, H1, "rack 4");
        set_password(away, H1, Some(SSH_PASSWORD));
        remove(two, gone);
        meet(&[two]);
        join(service, &later);
        meet(&[two, &later]);
        add_host(&later, H2, "two");
        meet(&[&later, two]);
        remove(two, &later);
        meet(&[two]);
        assert_eq!(key_epoch(service), 3);
        meet(&[away, two]);
        for d in [away, two] {
            assert!(repo::get_host(&state(d), H2).is_ok());
            assert_eq!(notes(d, H1), "rack 4");
            assert_eq!(password(d, H1).as_deref(), Some(SSH_PASSWORD));
        }
    });
}

#[test]
fn a_device_that_was_signed_out_during_a_removal_catches_up() {
    three_devices(|service, out, two, gone| {
        note(out, H1, "rack 4");
        controller::sign_out(&out.env()).unwrap();
        remove(two, gone);
        meet(&[two]);
        service.login(out);
        meet(&[out, two]);
        assert_eq!(notes(two, H1), "rack 4");
    });
}

#[test]
fn what_was_saved_while_signed_out_outlives_a_removal() {
    three_devices(|service, out, two, gone| {
        controller::sign_out(&out.env()).unwrap();
        add_host(out, H2, "two");
        set_password(out, H1, Some("the first password"));
        set_password(out, H2, Some(SSH_PASSWORD));
        let (fingerprint, text) = add_key(out, "work");
        remove(two, gone);
        meet(&[two]);
        set_password(out, H1, Some("the second password"));
        service.login(out);
        meet(&[out, two]);
        for d in [out, two] {
            assert_eq!(password(d, H1).as_deref(), Some("the second password"));
            assert_eq!(password(d, H2).as_deref(), Some(SSH_PASSWORD));
            assert_eq!(private_key(d, &fingerprint).as_ref(), Some(&text));
        }
    });
}

#[test]
fn changes_two_devices_made_to_one_host_merge_over_a_key_change() {
    let user = |d: &TestDevice, name: &str| {
        edit(d, |s, now| {
            let host = repo::get_host(s, H1)?;
            repo::update_host(s, H1, &host.revision, HostPayload { user: name.into(), ..host.host.payload.clone() }, now)
        })
    };
    for other_first in [false, true] {
        three_devices(|_, one, two, gone| {
            note(one, H1, "rack 4");
            user(two, "ops");
            remove(two, gone);
            meet(&if other_first { [one, two] } else { [two, one] });
            for d in [one, two] {
                assert_eq!(notes(d, H1), "rack 4");
                assert_eq!(repo::get_host(&state(d), H1).unwrap().host.payload.user, "ops");
            }
        });
    }
}

#[test]
fn a_conflict_that_waited_for_an_answer_can_still_be_settled() {
    three_devices(|_, one, two, gone| {
        for (d, value) in [(one, "the first password"), (two, "the second password")] {
            set_password(d, H1, Some(value));
            note(d, H1, value);
            settle(d);
        }
        assert_eq!(conflicts::review(&two.env()).unwrap().len(), 2);
        remove(one, gone);
        for d in [one, two, one] {
            settle(d);
        }
        assert_eq!(conflicts::review(&two.env()).unwrap().len(), 2);
        while let Some(conflict) = conflicts::review(&two.env()).unwrap().first() {
            conflicts::resolve(&two.env(), &conflict.id, &conflict.token, Choice::Local, None).unwrap();
        }
        meet(&[two, one]);
        for d in [one, two] {
            assert_eq!(password(d, H1).as_deref(), Some("the second password"));
            assert_eq!(notes(d, H1), "the second password");
        }
    });
}

#[test]
fn a_change_cut_off_while_it_was_sent_arrives_once() {
    for taken in [true, false] {
        three_devices(|service, one, two, gone| {
            note(one, H1, "rack 4");
            set_password(one, H1, Some(SSH_PASSWORD));
            cut_off_push(service, one, taken);
            let written = service.state.lock().unwrap().history.len();
            remove(two, gone);
            meet(&[two, one]);
            for d in [one, two] {
                assert_eq!(notes(d, H1), "rack 4");
                assert_eq!(password(d, H1).as_deref(), Some(SSH_PASSWORD));
            }
            if taken {
                assert_eq!(service.state.lock().unwrap().history.len(), written, "nothing is written twice");
            }
        });
    }
}

/// Device one sends `first` and the connection is cut, with the write taken by the server or not. Then it makes `second`, and another
/// device is removed before it syncs again: `check` reads both devices that stay.
fn changed_again_before_a_removal(first: impl Fn(&TestDevice), second: impl Fn(&TestDevice), check: impl Fn(&TestDevice)) {
    for taken in [true, false] {
        three_devices(|service, one, two, gone| {
            first(one);
            cut_off_push(service, one, taken);
            second(one);
            remove(two, gone);
            meet(&[two, one]);
            check(one);
            check(two);
        });
    }
}

#[test]
fn a_host_changed_again_after_its_change_was_cut_off_has_the_later_one() {
    changed_again_before_a_removal(|d| note(d, H1, "rack 4"), |d| note(d, H1, "rack 5"), |d| assert_eq!(notes(d, H1), "rack 5"));
}

#[test]
fn a_host_deleted_after_its_change_was_cut_off_stays_deleted() {
    for first in [(|d| note(d, H1, "rack 4")) as fn(&TestDevice), |d| set_password(d, H1, Some(SSH_PASSWORD))] {
        changed_again_before_a_removal(first, |d| remove_host(d, H1), |d| {
            assert!(repo::get_host(&state(d), H1).is_err());
            assert_eq!(live_passwords(d), 0);
        });
    }
}

#[test]
fn a_host_deleted_after_its_creation_was_cut_off_stays_deleted() {
    changed_again_before_a_removal(|d| add_host(d, H2, "two"), |d| remove_host(d, H2), |d| assert!(repo::get_host(&state(d), H2).is_err()));
}

#[test]
fn a_password_changed_again_after_its_change_was_cut_off_is_the_later_one() {
    for later in [Some("the second password"), None] {
        changed_again_before_a_removal(
            |d| set_password(d, H1, Some("the first password")),
            |d| set_password(d, H1, later),
            |d| assert_eq!(password(d, H1).as_deref(), later),
        );
    }
}

#[test]
fn a_private_key_deleted_after_its_import_was_cut_off_stays_deleted() {
    let added = std::cell::RefCell::new(None);
    changed_again_before_a_removal(
        |d| *added.borrow_mut() = Some(add_key(d, "work").0),
        |d| remove_key(d, added.borrow().as_ref().unwrap()),
        |d| assert_eq!(private_key(d, added.borrow().as_ref().unwrap()), None),
    );
}

#[test]
fn a_key_change_that_is_cut_off_goes_on() {
    for committed in [true, false] {
        three_devices(|service, one, two, gone| {
            note(one, H1, "rack 4");
            remove(two, gone);
            {
                let mut server = service.state.lock().unwrap();
                server.lose_commit_response_once = committed;
                server.lose_stage_response_once = !committed;
            }
            cut_off(two);
            if !committed {
                // The other device waits for it: no error, and no second change of the key.
                automatic::step(&one.env()).unwrap();
                for _ in 0..3 {
                    assert!(!crate::sync::central::round::sync_once(&one.env()).unwrap().more);
                }
                assert!(controller::status(&one.env()).unwrap().error.is_none());
            }
            meet(&[two, one]);
            assert_eq!(key_epoch(service), 2);
            assert_eq!(service.state.lock().unwrap().begun_rotations.iter().collect::<std::collections::BTreeSet<_>>().len(), 1);
            assert_eq!(notes(two, H1), "rack 4");
        });
    }
}

#[test]
fn a_device_lost_while_it_changes_the_key_can_be_removed_too() {
    three_devices(|service, one, two, gone| {
        note(one, H1, "rack 4");
        remove(two, gone);
        service.state.lock().unwrap().lose_stage_response_once = true;
        cut_off(two);
        automatic::step(&one.env()).unwrap();
        assert_eq!(state(one).local.central.unwrap().control.phase, crate::sync::central::client_state::Phase::Rekey);
        // Meanwhile the library can be edited, except for what is encrypted as it is saved.
        note(one, H1, "rack 5");
        let (before, generation) = record_runtime::snapshot(&one.env()).unwrap();
        let revision = repo::get_host(&before, H1).unwrap().revision;
        assert!(passwords::change(&one.env(), H1, &revision, generation, None, Some(SSH_PASSWORD)).is_err());
        assert_eq!(state(one), before);
        remove(one, two);
        meet(&[one]);
        assert_eq!(key_epoch(service), 2);
        assert_eq!(notes(one, H1), "rack 5");
        set_password(one, H1, Some(SSH_PASSWORD));
        meet(&[one]);
    });
}

/// `minutes` pass on every one of `devices`.
pub(super) fn later(service: &Service, devices: &[&TestDevice], minutes: u64) {
    let now = devices.iter().map(|d| d.env().now()).max().unwrap() + minutes * 60_000;
    for d in devices {
        d.clock.advance(now.saturating_sub(d.env().now()));
    }
    service.state.lock().unwrap().session_expires_at_ms = Some(now + 300_000);
}
/// The keys the server was asked to begin, each once.
fn begun(service: &Service) -> usize {
    service.state.lock().unwrap().begun_rotations.iter().collect::<std::collections::BTreeSet<_>>().len()
}
/// `two` removes `gone`, begins the new key and is cut off.
fn maker_stops(service: &Service, two: &TestDevice, gone: &TestDevice) {
    remove(two, gone);
    service.state.lock().unwrap().lose_stage_response_once = true;
    cut_off(two);
}
/// A round that finds nothing it can do, and says nothing.
fn waits(d: &TestDevice) {
    assert!(!crate::sync::central::round::sync_once(&d.env()).unwrap().more);
    assert!(controller::status(&d.env()).unwrap().error.is_none());
    assert_eq!(state(d).local.central.unwrap().control.phase, crate::sync::central::client_state::Phase::Rekey);
}

#[test]
fn another_device_makes_the_key_when_the_one_at_it_does_not_go_on() {
    three_devices(|service, one, two, gone| {
        note(two, H1, "rack 4");
        maker_stops(service, two, gone);
        automatic::step(&one.env()).unwrap();
        waits(one);
        later(service, &[one, two], 9);
        waits(one);
        assert_eq!(begun(service), 1);
        later(service, &[one, two], 1);
        meet(&[one]);
        assert_eq!((begun(service), key_epoch(service)), (2, 2));
        set_password(one, H1, Some(SSH_PASSWORD));
        meet(&[one]);
        // The first device comes back, takes the key and sends what waited there.
        meet(&[two, one]);
        assert_eq!((begun(service), key_epoch(service)), (2, 2));
        for d in [one, two] {
            assert_eq!(notes(d, H1), "rack 4");
            assert_eq!(password(d, H1).as_deref(), Some(SSH_PASSWORD));
        }
    });
}

#[test]
fn a_key_that_gets_on_is_left_to_the_device_that_makes_it() {
    three_devices(|service, one, two, gone| {
        // More versions than one request takes.
        for at in 0..40 {
            note(two, H1, &format!("rack {at}"));
            settle(two);
        }
        meet(&[one, two]);
        maker_stops(service, two, gone);
        automatic::step(&one.env()).unwrap();
        waits(one);
        later(service, &[one, two], 9);
        service.state.lock().unwrap().lose_stage_response_once = true;
        cut_off(two);
        waits(one);
        later(service, &[one, two], 9);
        waits(one);
        assert_eq!(begun(service), 1);
        later(service, &[one, two], 1);
        meet(&[one, two]);
        assert_eq!((begun(service), key_epoch(service)), (2, 2));
    });
}

#[test]
fn a_device_whose_key_was_given_up_makes_another_or_waits_for_the_one_under_way() {
    for other_goes_on in [false, true] {
        three_devices(|service, one, two, gone| {
            note(two, H1, "rack 4");
            maker_stops(service, two, gone);
            automatic::step(&one.env()).unwrap();
            waits(one);
            later(service, &[one, two], 10);
            if other_goes_on {
                // `one` takes over and is cut off as well.
                service.state.lock().unwrap().lose_stage_response_once = true;
                cut_off(one);
                waits(two);
                assert_eq!(begun(service), 2);
                later(service, &[one, two], 10);
            } else {
                // `one` gave up the first key and got no further.
                service.state.lock().unwrap().abort_rotation();
            }
            meet(&[two]);
            meet(&[one, two]);
            assert_eq!(key_epoch(service), 2);
            assert_eq!(notes(one, H1), "rack 4");
        });
    }
}

#[test]
fn a_device_whose_key_is_given_up_while_it_is_at_it_says_nothing_and_goes_on() {
    for request in ["stage", "commit"] {
        three_devices(|service, one, two, gone| {
            note(two, H1, "rack 4");
            remove(two, gone);
            service.state.lock().unwrap().meanwhile = Some((request, Box::new(Account::abort_rotation)));
            automatic::step(&two.env()).unwrap();
            assert!(service.state.lock().unwrap().meanwhile.is_none());
            assert!(controller::status(&two.env()).unwrap().error.is_none());
            meet(&[two, one]);
            assert_eq!((begun(service), key_epoch(service)), (2, 2));
            assert_eq!(notes(one, H1), "rack 4");
        });
    }
}

#[test]
fn a_key_the_server_does_not_take_is_an_error_when_nobody_else_is_at_it() {
    three_devices(|service, one, two, gone| {
        remove(two, gone);
        service.state.lock().unwrap().refuse_commit_once = true;
        assert!(automatic::step(&two.env()).is_err());
        assert!(controller::status(&two.env()).unwrap().error.is_some());
        two.env().runtime.core.lock().unwrap().central_poll.retry_at = None;
        meet(&[two, one]);
        assert_eq!((begun(service), key_epoch(service)), (1, 2));
    });
}

#[test]
fn a_device_that_takes_over_yields_to_what_happened_meanwhile() {
    three_devices(|service, one, two, gone| {
        maker_stops(service, two, gone);
        automatic::step(&one.env()).unwrap();
        waits(one);
        later(service, &[one, two], 10);
        // The request is cut off, and repeated without another wait.
        service.state.lock().unwrap().refuse_abort_once = true;
        cut_off(one);
        assert_eq!(begun(service), 1);
        // A third device was faster.
        service.state.lock().unwrap().meanwhile = Some(("abort", Box::new(Account::abort_rotation)));
        meet(&[one, two]);
        assert!(service.state.lock().unwrap().meanwhile.is_none());
        assert_eq!((begun(service), key_epoch(service)), (2, 2));
    });
}

#[test]
fn of_two_devices_that_change_the_key_at_once_one_waits_for_the_other() {
    three_devices(|service, one, two, gone| {
        note(one, H1, "rack 4");
        remove(two, gone);
        automatic::step(&one.env()).unwrap();
        service.state.lock().unwrap().lose_stage_response_once = true;
        cut_off(one);
        {
            // The server took the other device's change first.
            let mut server = service.state.lock().unwrap();
            server.rotation = None;
            server.lose_stage_response_once = true;
        }
        cut_off(two);
        for _ in 0..2 {
            assert!(!crate::sync::central::round::sync_once(&one.env()).unwrap().more);
        }
        meet(&[two, one]);
        assert_eq!(key_epoch(service), 2);
        assert_eq!(notes(two, H1), "rack 4");
    });
}

#[test]
fn a_new_key_is_the_only_thing_that_may_change_with_it() {
    use crate::sync::central::epoch_carry::verify;
    three_devices(|_, _, two, gone| {
        set_password(two, H1, Some(SSH_PASSWORD));
        add_key(two, "work");
        settle(two);
        let before = state(two);
        remove(two, gone);
        meet(&[two]);
        let after = state(two);
        assert_ne!(before.local.central_projection, after.local.central_projection);
        verify(&before, &after).unwrap();
        let tampered: [(&str, fn(&mut SyncStateV3)); 6] = [
            ("content", |s| basis(s).remote.content_hash = "1".repeat(64)),
            ("revision", |s| basis(s).remote.revision += 1),
            ("order", |s| basis(s).wire.version.sequence = "16384".into()),
            ("write", |s| basis(s).wire.version.envelope.header.operation_id = "1".repeat(32)),
            ("a record less", |s| {
                s.local.central_projection.as_mut().unwrap().bases.pop_first();
            }),
            ("a row", |s| {
                s.local.hosts.clear();
                s.account = None;
            }),
        ];
        for (what, tamper) in tampered {
            let mut changed = after.clone();
            tamper(&mut changed);
            assert_ne!(changed, after, "{what}");
            assert!(verify(&before, &changed).is_err(), "{what}");
        }
        // A waiting change goes over as it is, and none may be lost or appear.
        note(two, H1, "rack 4");
        let with_change = capture(two);
        let mut other = with_change.clone();
        other.local.central.as_mut().unwrap().replica.as_mut().unwrap().pending.clear();
        assert!(verify(&with_change, &with_change).is_ok());
        assert!(verify(&with_change, &other).is_err(), "a waiting change lost");
        assert!(verify(&other, &with_change).is_err(), "a waiting change from nowhere");
    });
}
fn basis(state: &mut SyncStateV3) -> &mut crate::sync::central::projection_state::Basis {
    state.local.central_projection.as_mut().unwrap().bases.values_mut().next().unwrap()
}
/// The state of `d` with its latest edits as waiting changes.
fn capture(d: &TestDevice) -> SyncStateV3 {
    let state = state(d);
    let context = central_local::Context::load(&d.env(), &state).unwrap();
    crate::sync::central::capture_public(&state, context.keys(), context.signer()).unwrap()
}
