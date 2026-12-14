//! Two devices that changed the same library without hearing of each other, then synced one after the other. Every case runs with
//! either device reaching the server first, and must leave both devices with the same library, nothing waiting to be sent and no
//! further round that writes anything.
use super::*;
use crate::sync::{
    central::{
        conflicts::{self, Choice},
        notices::{self, Settled},
    },
    record_groups as groups,
    record_repository::RepositoryError,
    records_v3::{GroupPayload, InheritedField, StoredHostKey, SyncStateV3},
    transports,
};
use std::collections::{BTreeMap, BTreeSet};

const H1: &str = "00000000000000a1";
const H2: &str = "00000000000000a2";
const G1: &str = "00000000000000b1";
const G2: &str = "00000000000000b2";
const G3: &str = "00000000000000b3";

fn host(alias: &str) -> HostPayload {
    serde_json::from_value(json!({"schema":2,"alias":alias,"hostname":format!("{alias}.invalid"),"user":"fixture","port":22,"auth":"password"})).unwrap()
}
fn group(name: &str, parent: Option<&str>) -> GroupPayload {
    GroupPayload { schema: 1, name: name.into(), parent_id: parent.map(Into::into), defaults: Default::default() }
}
fn edit(d: &TestDevice, change: impl Fn(&SyncStateV3, u64) -> Result<SyncStateV3, RepositoryError>) {
    d.clock.advance(1000);
    crate::sync::record_commands::edit_records(&d.env(), |s, now| change(s, now).map_err(|e| crate::error::AppError::Other(e.to_string()))).unwrap();
}
fn change_host(d: &TestDevice, id: &str, f: impl Fn(&mut HostPayload)) {
    edit(d, |s, now| {
        let v = repo::get_host(s, id)?;
        let mut p = v.host.payload.clone();
        f(&mut p);
        repo::update_host(s, id, &v.revision, p, now)
    });
}
fn add_host(d: &TestDevice, id: &str, p: HostPayload) {
    edit(d, |s, now| repo::create_host(s, id, HostScope::Local, p.clone(), now));
}
/// As the app deletes a host: its route goes with it.
fn remove_host(d: &TestDevice, id: &str) {
    d.clock.advance(1000);
    crate::sync::record_commands::edit_records(&d.env(), |s, now| {
        crate::sync::record_commands::delete_host_with_route(s, id, &repo::get_host(s, id).unwrap().revision, now)
    })
    .unwrap();
}
fn pin_host(d: &TestDevice, id: &str, key: &str) {
    let key = ssh_key::PublicKey::from_openssh(key).unwrap();
    let blob = key.to_openssh().unwrap().split(' ').nth(1).unwrap().to_owned();
    edit(d, |s, now| {
        let v = repo::get_host(s, id)?;
        let endpoint = repo::HostEndpoint { hostname: v.effective_payload.hostname.clone(), port: v.effective_payload.port };
        let pin = StoredHostKey {
            algorithm: key.algorithm().to_string(),
            public_key: blob.clone(),
            fingerprint: key.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
            pinned_at_ms: now,
            pinned_by_device_id: s.device_id.clone(),
        };
        repo::pin_host_key(s, id, &endpoint, None, pin, now)
    });
}
fn add_group(d: &TestDevice, id: &str, p: GroupPayload) {
    edit(d, |s, now| groups::create_group(s, id, HostScope::Local, p.clone(), true, now));
}
fn change_group(d: &TestDevice, id: &str, f: impl Fn(&mut GroupPayload)) {
    edit(d, |s, now| {
        let v = groups::list_groups(s)?.into_iter().find(|g| g.group.id == id).unwrap();
        let mut p = v.group.payload.clone();
        f(&mut p);
        groups::update_group(s, id, &v.revision, p, now)
    });
}
fn remove_group(d: &TestDevice, id: &str) {
    edit(d, |s, now| {
        let v = groups::list_groups(s)?.into_iter().find(|g| g.group.id == id).unwrap();
        let token = groups::deletion_snapshot_token(&repo::snapshot(s)?)?;
        groups::delete_group(s, id, &v.revision, Some(&token), now)
    });
}
fn into(d: &TestDevice, id: &str, group: &str) {
    change_host(d, id, |h| {
        h.schema = 3;
        h.group_id = Some(group.into());
    });
}
fn two_hosts(d: &TestDevice) {
    add_host(d, H1, host("one"));
    add_host(d, H2, host("two"));
}

fn state(d: &TestDevice) -> SyncStateV3 {
    record_runtime::snapshot(&d.env()).unwrap().0
}
/// What a person sees of the library: every host, with the group problem that keeps it from connecting, and every group.
#[derive(Debug, PartialEq)]
struct Library {
    hosts: Vec<(String, HostPayload, Option<String>)>,
    groups: Vec<(String, GroupPayload, Option<String>)>,
    routes: Vec<String>,
}
impl Library {
    fn of(d: &TestDevice) -> Self {
        let state = state(d);
        let hosts = repo::snapshot(&state).unwrap().hosts;
        Self {
            routes: hosts.iter().filter(|v| transports::get(&state, &v.host.id).is_some()).map(|v| v.host.id.clone()).collect(),
            hosts: hosts.into_iter().map(|v| (v.host.id, v.host.payload, v.group_error)).collect(),
            groups: groups::list_groups(&state).unwrap().into_iter().map(|g| (g.group.id, g.group.payload, g.group_error)).collect(),
        }
    }
    fn host(&self, id: &str) -> &HostPayload {
        &self.hosts.iter().find(|(known, ..)| known == id).unwrap_or_else(|| panic!("no host {id} in {self:?}")).1
    }
    fn group(&self, id: &str) -> &GroupPayload {
        &self.groups.iter().find(|(known, ..)| known == id).unwrap_or_else(|| panic!("no group {id} in {self:?}")).1
    }
    fn has_host(&self, id: &str) -> bool {
        self.hosts.iter().any(|(known, ..)| known == id)
    }
    fn has_group(&self, id: &str) -> bool {
        self.groups.iter().any(|(known, ..)| known == id)
    }
    /// Every host connects and every group takes edits: no group problem, no name twice in one place.
    fn assert_usable(&self, name: &str) {
        for problem in self.hosts.iter().filter_map(|h| h.2.as_ref()).chain(self.groups.iter().filter_map(|g| g.2.as_ref())) {
            panic!("{name}: {problem} in {self:?}");
        }
        let aliases: std::collections::BTreeSet<_> = self.hosts.iter().map(|h| &h.1.alias).collect();
        assert_eq!(aliases.len(), self.hosts.len(), "{name}: an alias twice in {self:?}");
        let names: std::collections::BTreeSet<_> = self.groups.iter().map(|g| (&g.1.parent_id, &g.1.name)).collect();
        assert_eq!(names.len(), self.groups.len(), "{name}: a group name twice in one place in {self:?}");
    }
}
/// The last change of the library this device has read.
fn sequence(d: &TestDevice) -> u64 {
    state(d).local.central.unwrap().replica.unwrap().checkpoint.sequence
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Order {
    FirstThenSecond,
    SecondThenFirst,
}

fn round(d: &TestDevice) {
    automatic::step(&d.env()).unwrap();
}
fn reconnect(one: &TestDevice, two: &TestDevice, order: Order) {
    let [first, then] = if order == Order::FirstThenSecond { [one, two] } else { [two, one] };
    for d in [first, then, first, then, first] {
        round(d);
        round(d);
    }
}
/// Two devices with the library `setup` leaves, both changed while apart by `a` and `b`, then synced in each order. `check` reads
/// the two devices once they have met again; what is in conflict there is its to settle.
fn apart(name: &str, setup: impl Fn(&TestDevice), a: impl Fn(&TestDevice), b: impl Fn(&TestDevice), check: impl Fn(&TestDevice, &TestDevice, Order)) {
    for order in [Order::FirstThenSecond, Order::SecondThenFirst] {
        let service = Service::automatic();
        super::super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
            let (one, two) = (device("merge-a"), device("merge-b"));
            join(&service, &one);
            setup(&one);
            settle(&one);
            join(&service, &two);
            settle(&one);
            settle(&two);
            assert_eq!(Library::of(&one), Library::of(&two), "{name}: the devices start alike");
            a(&one);
            b(&two);
            reconnect(&one, &two, order);
            check(&one, &two, order);
        });
    }
}
/// As `apart`, for changes that merge by themselves: nothing is left to settle, both devices hold the same usable library, and
/// another round of each writes nothing. `check` reads that library.
fn merges(name: &str, setup: impl Fn(&TestDevice), a: impl Fn(&TestDevice), b: impl Fn(&TestDevice), check: impl Fn(&Library, Order)) {
    apart(name, setup, a, b, |one, two, order| check(&agreed(name, one, two), order));
}
fn agreed(name: &str, one: &TestDevice, two: &TestDevice) -> Library {
    let library = Library::of(one);
    assert_eq!(library, Library::of(two), "{name}: the same library on both devices");
    let last = sequence(one);
    for d in [one, two, one] {
        let status = controller::status(&d.env()).unwrap();
        assert_eq!((status.pending, status.conflicts), (0, 0), "{name}: nothing waits");
        assert_eq!(sequence(d), last, "{name}: everything is read, and a further round writes nothing");
        round(d);
    }
    assert_eq!(sequence(one), last, "{name}: a further round writes nothing");
    library.assert_usable(name);
    library
}

#[test]
fn changes_to_different_records_all_arrive() {
    merges("different hosts", two_hosts, |d| change_host(d, H1, |h| h.port = 2201), |d| change_host(d, H2, |h| h.port = 2202), |library, _| {
        assert_eq!((library.host(H1).port, library.host(H2).port), (2201, 2202));
    });
    merges("both add a group", two_hosts, |d| add_group(d, G1, group("left", None)), |d| add_group(d, G2, group("right", None)), |library, _| {
        assert!(library.has_group(G1) && library.has_group(G2));
    });
}

#[test]
fn changes_to_different_settings_of_one_record_are_both_kept() {
    merges("port and notes", two_hosts, |d| change_host(d, H1, |h| h.port = 2201), |d| change_host(d, H1, |h| h.notes = "rack 4".into()), |library, _| {
        assert_eq!((library.host(H1).port, library.host(H1).notes.as_str()), (2201, "rack 4"));
    });
    merges("the same change", two_hosts, |d| change_host(d, H1, |h| h.port = 2201), |d| change_host(d, H1, |h| h.port = 2201), |library, _| {
        assert_eq!(library.host(H1).port, 2201);
    });
    merges(
        "a group's name and its defaults",
        |d| add_group(d, G1, group("team", None)),
        |d| change_group(d, G1, |g| g.name = "crew".into()),
        |d| change_group(d, G1, |g| g.defaults.port = Some(2222)),
        |library, _| assert_eq!((library.group(G1).name.as_str(), library.group(G1).defaults.port), ("crew", Some(2222))),
    );
}

#[test]
fn several_changes_on_each_device_merge_record_by_record() {
    merges(
        "several records",
        |d| {
            two_hosts(d);
            add_group(d, G1, group("team", None));
        },
        |d| {
            change_host(d, H1, |h| h.port = 2201);
            change_host(d, H2, |h| h.tags = vec!["prod".into()]);
            change_group(d, G1, |g| g.name = "crew".into());
        },
        |d| {
            change_host(d, H1, |h| h.user = "ops".into());
            into(d, H2, G1);
            change_group(d, G1, |g| g.defaults.keepalive_secs = Some(10));
        },
        |library, _| {
            assert_eq!((library.host(H1).port, library.host(H1).user.as_str()), (2201, "ops"));
            assert_eq!((library.host(H2).tags.len(), library.host(H2).group_id.as_deref()), (1, Some(G1)));
            assert_eq!((library.group(G1).name.as_str(), library.group(G1).defaults.keepalive_secs), ("crew", Some(10)));
        },
    );
}

#[test]
fn the_same_server_key_approved_on_both_devices_asks_nothing() {
    merges("one server key", two_hosts, |d| pin_host(d, H1, ED25519), |d| pin_host(d, H1, ED25519), |library, _| {
        assert!(library.host(H1).host_key.is_some());
    });
    merges("a server key and notes", two_hosts, |d| pin_host(d, H1, ED25519), |d| change_host(d, H1, |h| h.notes = "rack 4".into()), |library, _| {
        assert!(library.host(H1).host_key.is_some() && library.host(H1).notes == "rack 4");
    });
}

#[test]
fn one_setting_changed_to_different_values_is_asked_about_and_the_rest_merges() {
    for choice in [Choice::Local, Choice::Remote] {
        apart(
            "two users",
            two_hosts,
            |d| change_host(d, H1, |h| { h.user = "ops".into(); h.port = 2201; }),
            |d| change_host(d, H1, |h| { h.user = "root".into(); h.notes = "rack 4".into(); }),
            |one, two, _| {
                let asked: Vec<_> = [one, two].into_iter().filter(|d| controller::status(&d.env()).unwrap().conflicts == 1).collect();
                let [asked] = asked[..] else { panic!("one device asks, not {}", asked.len()) };
                let review = conflicts::review(&asked.env()).unwrap();
                let (local, remote) = (review[0].local.clone().unwrap(), review[0].remote.clone().unwrap());
                let differ: Vec<_> = local.as_object().unwrap().iter().filter(|(key, value)| remote.get(key) != Some(value)).map(|(key, _)| key.as_str()).collect();
                assert_eq!(differ, ["user"], "only what must be chosen differs");
                let expected = if matches!(choice, Choice::Local) { &local } else { &remote }["user"].as_str().unwrap().to_owned();
                conflicts::resolve(&asked.env(), &review[0].id, &review[0].token, choice, None).unwrap();
                reconnect(one, two, Order::FirstThenSecond);
                let library = agreed("two users", one, two);
                let host = library.host(H1);
                assert_eq!((&host.user, host.port, host.notes.as_str()), (&expected, 2201, "rack 4"));
            },
        );
    }
}

#[test]
fn an_edit_outlives_a_deletion_on_the_other_device() {
    merges("delete and edit", two_hosts, |d| remove_host(d, H1), |d| change_host(d, H1, |h| h.notes = "rack 4".into()), |library, _| {
        assert_eq!(library.host(H1).notes, "rack 4");
    });
    merges(
        "delete and edit a group",
        |d| add_group(d, G1, group("team", None)),
        |d| remove_group(d, G1),
        |d| change_group(d, G1, |g| g.defaults.port = Some(2222)),
        |library, _| assert_eq!(library.group(G1).defaults.port, Some(2222)),
    );
    merges("both delete", two_hosts, |d| remove_host(d, H1), |d| remove_host(d, H1), |library, _| {
        assert!(!library.has_host(H1) && library.has_host(H2));
    });
}

#[test]
fn a_host_that_outlives_its_deletion_keeps_its_route() {
    let route = || {
        serde_json::from_value::<transports::HostTransport>(json!({"host_id":H1,"kind":{"type":"gcp_iap","project":"acme-dev-654321","zone":"asia-east1-b","instance":"web-1"}})).unwrap()
    };
    merges(
        "a deleted host's route",
        |d| {
            two_hosts(d);
            edit(d, |s, now| transports::set(s, H1, None, Some(route()), now));
        },
        |d| remove_host(d, H1),
        |d| change_host(d, H1, |h| h.notes = "rack 4".into()),
        |library, _| {
            assert_eq!(library.host(H1).notes, "rack 4");
            assert_eq!(library.routes, [H1]);
        },
    );
}

/// Saves `value` as the password of host `id`, or removes the one it has.
fn set_password(d: &TestDevice, id: &str, value: Option<&str>) {
    let (s, generation) = record_runtime::snapshot(&d.env()).unwrap();
    let invocation = central_local::invocation(&s).map(|i| i.with_generation(generation));
    passwords::change(&d.env(), id, &repo::get_host(&s, id).unwrap().revision, generation, invocation.as_ref(), value).unwrap();
}
fn save_password(d: &TestDevice, id: &str) {
    set_password(d, id, Some(SSH_PASSWORD));
}
fn password(d: &TestDevice, id: &str) -> Option<String> {
    passwords::read(&d.env(), id).unwrap().map(|value| value.to_string())
}
#[test]
fn a_host_that_outlives_its_deletion_keeps_its_saved_password() {
    apart(
        "a deleted host's password",
        |d| {
            two_hosts(d);
            save_password(d, H1);
        },
        |d| remove_host(d, H1),
        |d| change_host(d, H1, |h| h.notes = "rack 4".into()),
        |one, two, _| {
            agreed("a deleted host's password", one, two);
            for d in [one, two] {
                assert_eq!(password(d, H1).as_deref(), Some(SSH_PASSWORD));
            }
        },
    );
}

/// What each device was told its merges decided, the newest last.
fn told(d: &TestDevice) -> Vec<Settled> {
    notices::list(&d.env()).into_iter().map(|notice| notice.settled).collect()
}
#[test]
fn a_kept_record_is_told_where_its_deletion_was_seen_and_a_repair_where_it_was_made() {
    let kept = |deleted_here| Settled::Kept { record: notices::Record::Host, name: "one".into(), deleted_here };
    apart("delete and edit", two_hosts, |d| remove_host(d, H1), |d| change_host(d, H1, |h| h.notes = "rack 4".into()), |one, two, order| {
        // A deletion that came second never reached the device that changed the host.
        let reached = order == Order::FirstThenSecond;
        assert_eq!((told(one), told(two)), (vec![kept(true)], if reached { vec![kept(false)] } else { vec![] }));
        notices::dismiss(&one.env(), &[notices::list(&one.env())[0].id.clone()]).unwrap();
        assert_eq!((told(one).len(), told(two).len()), (0, usize::from(reached)), "reading it here says nothing for the other device");
    });
    apart(
        "a group deleted and a name given twice",
        |d| {
            add_group(d, G1, group("company", None));
            add_group(d, G2, group("team", Some(G1)));
        },
        |d| {
            remove_group(d, G2);
            add_host(d, H1, host("web-1"));
        },
        |d| {
            change_group(d, G1, |g| g.name = "firm".into());
            add_host(d, H2, HostPayload { schema: 3, group_id: Some(G2.into()), ..host("web-1") });
        },
        |one, two, order| {
            let moved = Settled::Moved { record: notices::Record::Host, name: "web-1".into(), group: "team".into(), to: Some("firm".into()) };
            let renamed = Settled::Renamed { record: notices::Record::Host, from: "web-1".into(), to: "web-1-2".into() };
            let (last, first) = if order == Order::FirstThenSecond { (two, one) } else { (one, two) };
            assert_eq!((told(last), told(first)), (vec![moved, renamed], vec![]));
        },
    );
    apart(
        "groups moved into each other",
        |d| {
            add_group(d, G1, group("left", None));
            add_group(d, G2, group("right", None));
        },
        |d| change_group(d, G1, |g| g.parent_id = Some(G2.into())),
        |d| change_group(d, G2, |g| g.parent_id = Some(G1.into())),
        |one, two, order| {
            let (d, name, into) = if order == Order::FirstThenSecond { (two, "right", "left") } else { (one, "left", "right") };
            assert_eq!(told(d), [Settled::MoveUndone { name: name.into(), into: into.into(), to: None }]);
        },
    );
}

#[test]
fn what_a_device_records_by_itself_does_not_bring_a_deleted_host_back() {
    merges("delete and approve its key", two_hosts, |d| remove_host(d, H1), |d| pin_host(d, H1, ED25519), |library, _| {
        assert!(!library.has_host(H1));
    });
    merges(
        "delete a host and its group",
        |d| {
            two_hosts(d);
            add_group(d, G1, group("team", None));
            into(d, H1, G1);
        },
        |d| remove_host(d, H1),
        |d| remove_group(d, G1),
        |library, _| assert!(!library.has_host(H1) && !library.has_group(G1)),
    );
}

#[test]
fn a_host_put_in_a_group_deleted_meanwhile_moves_to_the_level_above() {
    let inherits = |d: &TestDevice, group: &'static str| {
        change_host(d, H2, |h| {
            h.schema = 3;
            h.group_id = Some(group.into());
            h.inherit = vec![InheritedField::User, InheritedField::Port];
        });
    };
    merges(
        "a top-level group",
        |d| {
            two_hosts(d);
            add_group(d, G1, group("team", None));
            change_group(d, G1, |g| g.defaults.port = Some(2222));
        },
        |d| remove_group(d, G1),
        |d| inherits(d, G1),
        |library, _| {
            assert!(!library.has_group(G1));
            let host = library.host(H2);
            assert_eq!((host.group_id.as_deref(), host.port), (None, 2222), "it connects as it did in the group");
        },
    );
    merges(
        "a group inside another",
        |d| {
            two_hosts(d);
            add_group(d, G1, group("company", None));
            add_group(d, G2, group("team", Some(G1)));
            change_group(d, G1, |g| g.defaults.user = Some("ops".into()));
            change_group(d, G2, |g| g.defaults.port = Some(2222));
        },
        |d| remove_group(d, G2),
        |d| inherits(d, G2),
        |library, _| {
            let host = library.host(H2);
            assert_eq!(host.group_id.as_deref(), Some(G1));
            assert_eq!((host.port, host.inherit.as_slice()), (2222, &[InheritedField::User][..]), "only the deleted group's setting becomes the host's own");
        },
    );
    merges(
        "a whole branch",
        |d| {
            two_hosts(d);
            add_group(d, G1, group("company", None));
            add_group(d, G2, group("team", Some(G1)));
        },
        |d| remove_group(d, G1),
        |d| inherits(d, G2),
        |library, _| assert_eq!((library.host(H2).group_id.as_deref(), library.groups.len()), (None, 0)),
    );
}

#[test]
fn a_group_left_inside_a_deleted_one_moves_to_the_level_above() {
    merges(
        "a group changed inside a deleted one",
        |d| {
            add_group(d, G1, group("company", None));
            add_group(d, G2, group("region", Some(G1)));
            add_group(d, G3, group("team", Some(G2)));
        },
        |d| remove_group(d, G2),
        |d| change_group(d, G3, |g| g.defaults.port = Some(2222)),
        |library, _| {
            assert!(!library.has_group(G2));
            assert_eq!((library.group(G3).parent_id.as_deref(), library.group(G3).defaults.port), (Some(G1), Some(2222)));
        },
    );
    merges(
        "a group added inside a deleted one",
        |d| add_group(d, G1, group("company", None)),
        |d| remove_group(d, G1),
        |d| add_group(d, G2, group("team", Some(G1))),
        |library, _| assert_eq!((library.groups.len(), library.group(G2).parent_id.as_deref()), (1, None)),
    );
}

#[test]
fn a_host_edited_while_its_group_was_deleted_keeps_both_changes() {
    merges(
        "a host of a deleted group",
        |d| {
            two_hosts(d);
            add_group(d, G1, group("team", None));
            change_group(d, G1, |g| g.defaults.port = Some(2222));
            change_host(d, H1, |h| { h.schema = 3; h.group_id = Some(G1.into()); h.inherit = vec![InheritedField::Port]; });
        },
        |d| remove_group(d, G1),
        |d| change_host(d, H1, |h| h.notes = "rack 4".into()),
        |library, _| {
            let host = library.host(H1);
            assert_eq!((host.group_id.as_deref(), host.port, host.notes.as_str()), (None, 2222, "rack 4"));
        },
    );
}

#[test]
fn two_groups_moved_into_each_other_keep_the_first_move() {
    merges(
        "a loop of two groups",
        |d| {
            two_hosts(d);
            add_group(d, G1, group("left", None));
            add_group(d, G2, group("right", None));
            into(d, H1, G1);
        },
        |d| change_group(d, G1, |g| g.parent_id = Some(G2.into())),
        |d| change_group(d, G2, |g| g.parent_id = Some(G1.into())),
        |library, order| {
            let parents = (library.group(G1).parent_id.as_deref(), library.group(G2).parent_id.as_deref());
            assert_eq!(parents, if order == Order::FirstThenSecond { (Some(G2), None) } else { (None, Some(G1)) });
        },
    );
    merges(
        "a loop of three groups",
        |d| {
            add_group(d, G3, group("top", None));
            add_group(d, G1, group("left", Some(G3)));
            add_group(d, G2, group("right", Some(G3)));
        },
        |d| change_group(d, G1, |g| g.parent_id = Some(G2.into())),
        |d| change_group(d, G2, |g| g.parent_id = Some(G1.into())),
        |library, order| {
            let parents = (library.group(G1).parent_id.as_deref(), library.group(G2).parent_id.as_deref());
            assert_eq!(parents, if order == Order::FirstThenSecond { (Some(G2), Some(G3)) } else { (Some(G3), Some(G1)) }, "the later move goes back where it was");
        },
    );
}

#[test]
fn two_hosts_added_under_one_name_are_numbered() {
    let add = |id: &'static str, hostname: &'static str| move |d: &TestDevice| add_host(d, id, HostPayload { hostname: hostname.into(), ..host("web-1") });
    merges("one name", |d| add_host(d, "00000000000000a3", host("other")), add(H1, "10.0.0.1"), add(H2, "10.0.0.2"), |library, order| {
        let names = (library.host(H1).alias.as_str(), library.host(H2).alias.as_str());
        assert_eq!(names, if order == Order::FirstThenSecond { ("web-1", "web-1-2") } else { ("web-1-2", "web-1") });
        assert_eq!((library.host(H1).hostname.as_str(), library.host(H2).hostname.as_str()), ("10.0.0.1", "10.0.0.2"));
    });
    merges("a name already numbered", |d| add_host(d, "00000000000000a3", host("web-1-2")), add(H1, "10.0.0.1"), add(H2, "10.0.0.2"), |library, _| {
        let mut names: Vec<_> = library.hosts.iter().map(|h| h.1.alias.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["web-1", "web-1-2", "web-1-3"]);
    });
}

#[test]
fn two_groups_under_one_name_in_one_place_are_numbered() {
    merges("one group name", two_hosts, |d| add_group(d, G1, group("team", None)), |d| add_group(d, G2, group("team", None)), |library, order| {
        let names = (library.group(G1).name.as_str(), library.group(G2).name.as_str());
        assert_eq!(names, if order == Order::FirstThenSecond { ("team", "team (2)") } else { ("team (2)", "team") });
    });
    merges(
        "a group moved up beside its namesake",
        |d| {
            add_group(d, G1, group("company", None));
            add_group(d, G3, group("team", None));
        },
        |d| remove_group(d, G1),
        |d| add_group(d, G2, group("team", Some(G1))),
        |library, _| assert_eq!((library.group(G3).name.as_str(), library.group(G2).name.as_str()), ("team", "team (2)")),
    );
}

#[test]
fn a_deleted_jump_host_leaves_the_host_that_uses_it_as_it_is_and_says_which_one() {
    let lost = |record, name: &str, jump: Option<&str>| Settled::JumpLost { record, name: name.into(), jump: jump.map(Into::into) };
    apart("a deleted jump host", two_hosts, |d| remove_host(d, H1), |d| change_host(d, H2, |h| h.jump = vec![H1.into()]), |one, two, _| {
        let library = agreed("a deleted jump host", one, two);
        assert!(!library.has_host(H1));
        assert_eq!(library.host(H2).jump, [H1], "which host to go through instead is the person's to say");
        // The device that deleted it read of the route only afterwards, when the host had no name any more.
        assert_eq!(told(one), [lost(notices::Record::Host, "two", None)]);
        assert_eq!(told(two), [lost(notices::Record::Host, "two", Some("one"))]);
        for d in [one, two] {
            let library = repo::snapshot(&state(d)).unwrap();
            assert!(repo::route_problem(&library, H2).unwrap().contains("Edit “two” and choose another jump host"));
        }
        change_host(one, H2, |h| h.jump.clear());
        reconnect(one, two, Order::FirstThenSecond);
        agreed("a jump host removed from the route", one, two);
        assert_eq!((told(one).len(), told(two).len()), (1, 1), "said once");
    });
    apart(
        "a group's deleted jump host",
        |d| {
            two_hosts(d);
            add_group(d, G1, group("team", None));
        },
        |d| remove_host(d, H1),
        |d| change_group(d, G1, |g| g.defaults.jump = Some(vec![H1.into()])),
        |one, two, _| {
            agreed("a group's deleted jump host", one, two);
            assert_eq!(told(one), [lost(notices::Record::Group, "team", None)]);
            assert_eq!(told(two), [lost(notices::Record::Group, "team", Some("one"))]);
        },
    );
}

#[test]
fn a_device_that_joins_later_is_not_told_of_a_jump_host_it_never_had() {
    let service = Service::automatic();
    super::super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        let (one, two, later) = (device("merge-a"), device("merge-b"), device("merge-c"));
        join(&service, &one);
        two_hosts(&one);
        settle(&one);
        join(&service, &two);
        settle(&one);
        settle(&two);
        remove_host(&one, H1);
        change_host(&two, H2, |h| h.jump = vec![H1.into()]);
        reconnect(&one, &two, Order::FirstThenSecond);
        join(&service, &later);
        settle(&later);
        assert_eq!(Library::of(&later), Library::of(&one));
        assert_eq!((told(&one).len(), told(&two).len(), told(&later)), (1, 1, vec![]));
    });
}

fn add_key(d: &TestDevice, name: &str) -> (String, String) {
    let text = crate::vault::generate::generate(crate::vault::generate::KeyAlgorithm::Ed25519, "frank@laptop", None).unwrap().to_string();
    let (s, generation) = record_runtime::snapshot(&d.env()).unwrap();
    let invocation = central_local::invocation(&s).map(|i| i.with_generation(generation));
    let private = Zeroizing::new(text.clone());
    let key = crate::sync::record_keys::import_local_scoped(&d.env(), name, private, crate::vault::store::EntryOrigin::Imported, invocation.as_ref()).unwrap();
    (key.public.fingerprint, text)
}
fn private_key(d: &TestDevice, fingerprint: &str) -> Option<String> {
    let key = state(d).local.keys.into_values().find(|key| key.public.fingerprint == fingerprint)?;
    let vault = crate::vault::store::read_vault(&crate::vault::store::vault_path(&d.env().state_path), &d.keychain).unwrap();
    vault.get(&key.vault_id).unwrap().map(|entry| entry.private_key.clone())
}
fn remove_key(d: &TestDevice, fingerprint: &str) {
    let (s, generation) = record_runtime::snapshot(&d.env()).unwrap();
    let invocation = central_local::invocation(&s).map(|i| i.with_generation(generation));
    let snapshot = repo::snapshot(&s).unwrap();
    let reviewed = groups::deletion_snapshot_token(&snapshot).unwrap();
    let (id, public) = snapshot.keys.into_iter().find_map(|key| Some((key.id, key.public.filter(|public| public.fingerprint == fingerprint)?))).unwrap();
    crate::sync::record_keys::delete_scoped(&d.env(), &id, &public, &reviewed, true, generation, invocation.as_ref()).unwrap();
}
const ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF5M9xdffT0p33BD1LiLFTiEvrjv4IZMFADC81ex4ndf";

/// This device holds no edit it has not captured yet. A round that gets it another key captures nothing.
fn quiet(d: &TestDevice) -> bool {
    let at = || (sequence(d), state(d).local.central.unwrap().replica.unwrap().checkpoint.epoch);
    let before = at();
    round(d);
    let status = controller::status(&d.env()).unwrap();
    (status.pending, status.can_sync) == (0, true) && at() == before
}

/// A small generator with a fixed sequence, so a failing run repeats.
struct Random(u64);
impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
    fn of<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        (!items.is_empty()).then(|| &items[self.below(items.len())])
    }
}
/// One edit a person could make now; one the library refuses, such as a name already in use, is not made.
fn edit_at_random(d: &TestDevice, random: &mut Random, made: &mut u64) {
    const NAMES: [&str; 3] = ["web-1", "web-2", "db-1"];
    const TEAMS: [&str; 2] = ["team", "crew"];
    let library = Library::of(d);
    let hosts: Vec<_> = library.hosts.iter().map(|h| h.0.clone()).collect();
    let teams: Vec<_> = library.groups.iter().map(|g| g.0.clone()).collect();
    let (pick, value) = (random.below(22), random.below(3));
    let (host_id, team, parent) = (random.of(&hosts).cloned(), random.of(&teams).cloned(), random.of(&teams).cloned());
    let (name, jump) = (random.below(6), random.of(&hosts).cloned());
    *made += 1;
    let new_id = format!("{:016x}", 0xa000 + *made);
    d.clock.advance(1000);
    let change = |p: &mut HostPayload| match pick {
        2 => p.port = 2200 + value as u16,
        3 => p.notes = format!("note {value}"),
        4 => p.user = format!("user-{value}"),
        5 => p.hostname = format!("10.0.0.{value}"),
        6 => p.alias = NAMES[value].into(),
        7 | 8 => {
            p.schema = 3;
            p.group_id.clone_from(&team);
            p.inherit = [InheritedField::Port, InheritedField::User][..value.min(2)].to_vec();
        }
        20 | 21 => p.jump = jump.iter().filter(|_| value > 0).cloned().collect(),
        _ => p.tags = vec![format!("tag-{value}")],
    };
    let edited = crate::sync::record_commands::edit_records(&d.env(), |s, now| {
        let next = match (pick, &host_id, &team) {
            (0 | 16..=19, ..) => repo::create_host(s, &new_id, HostScope::Local, host(NAMES[value]), now),
            (1, Some(id), _) => repo::delete_host(s, id, &repo::get_host(s, id).unwrap().revision, now),
            (2..=9 | 20 | 21, Some(id), _) => {
                let view = repo::get_host(s, id).unwrap();
                let mut payload = view.host.payload.clone();
                change(&mut payload);
                repo::update_host(s, id, &view.revision, payload, now)
            }
            (10 | 11, ..) => groups::create_group(s, &new_id, HostScope::Local, group(TEAMS[name % 2], team.as_deref()), true, now),
            (12..=15, _, Some(id)) => {
                let view = groups::list_groups(s).unwrap().into_iter().find(|g| &g.group.id == id).unwrap();
                let mut payload = view.group.payload.clone();
                match pick {
                    12 => payload.defaults.port = Some(2300 + value as u16),
                    13 => payload.name = TEAMS[name % 2].into(),
                    14 => payload.parent_id.clone_from(&parent),
                    _ => {
                        let token = groups::deletion_snapshot_token(&repo::snapshot(s).unwrap()).unwrap();
                        return groups::delete_group(s, id, &view.revision, Some(&token), now).map_err(|e| crate::error::AppError::Other(e.to_string()));
                    }
                }
                groups::update_group(s, id, &view.revision, payload, now)
            }
            _ => Ok(s.clone()),
        };
        next.map_err(|e| crate::error::AppError::Other(e.to_string()))
    });
    drop(edited);
}

/// What a saved password belongs to: the host's address, port and user.
type Server = (String, u16, String);
fn servers(d: &TestDevice) -> BTreeMap<String, Server> {
    let hosts = repo::snapshot(&state(d)).unwrap().hosts;
    hosts.into_iter().map(|v| (v.host.id, (v.effective_payload.hostname, v.effective_payload.port, v.effective_payload.user))).collect()
}
/// The saved passwords a random run must not lose.
#[derive(Default)]
struct Passwords {
    /// What every device held when they last agreed.
    known: BTreeMap<String, (Server, String)>,
    /// What each device saved since, by host and device.
    saved: BTreeMap<(String, usize), (Server, String)>,
    /// The hosts whose password or record a device removed since.
    removed: BTreeSet<String>,
}
impl Passwords {
    /// Now and then saves or removes the password of a host of `d`, the device numbered `at`.
    fn edit_at_random(&mut self, d: &TestDevice, at: usize, random: &mut Random, made: u64) {
        let servers = servers(d);
        let pick = random.below(6);
        let Some(id) = random.of(&servers.keys().cloned().collect::<Vec<_>>()).cloned().filter(|_| pick < 3) else {
            return;
        };
        let value = format!("{SSH_PASSWORD} {made}");
        set_password(d, &id, (pick > 0).then_some(&value));
        if pick > 0 {
            self.saved.insert((id.clone(), at), (servers[&id].clone(), value));
        } else {
            self.saved.remove(&(id.clone(), at));
            self.removed.insert(id);
        }
    }
    /// Once the devices agree: they hold the same passwords, and each one that nobody removed, for a server that is still the same,
    /// is there.
    fn check(&mut self, name: &str, devices: &[Box<TestDevice>]) {
        let servers = servers(&devices[0]);
        let held = |d: &TestDevice| -> BTreeMap<String, Option<String>> { servers.keys().map(|id| (id.clone(), password(d, id))).collect() };
        let now = held(&devices[0]);
        for d in &devices[1..] {
            assert_eq!(now, held(d), "{name}: the same passwords on every device");
        }
        for (id, server) in servers.iter().filter(|(id, _)| !self.removed.contains(*id)) {
            let saved: Vec<_> = self.saved.iter().filter(|((of, _), _)| of == id).map(|(_, saved)| saved).collect();
            let expected: Vec<_> = if saved.is_empty() { self.known.get(id).into_iter().collect() } else { saved };
            if !expected.is_empty() && expected.iter().all(|(of, _)| of == server) {
                let held = now[id].as_ref();
                assert!(expected.iter().any(|(_, value)| Some(value) == held), "{name}: host {id} lost its password {expected:?}, it has {held:?}");
            }
        }
        self.known = now.into_iter().filter_map(|(id, value)| Some((id.clone(), (servers[&id].clone(), value?)))).collect();
        self.saved.clear();
        self.removed.clear();
    }
}

/// The private keys a random run must not lose, by fingerprint.
#[derive(Default)]
struct Keys(BTreeMap<String, String>);
impl Keys {
    /// Now and then adds a key to `d` or deletes one it has.
    fn edit_at_random(&mut self, d: &TestDevice, random: &mut Random, made: u64) {
        match random.below(12) {
            0 => {
                self.0.extend([add_key(d, &format!("key-{made}"))]);
            }
            1 => {
                let here: Vec<_> = self.0.keys().filter(|fingerprint| private_key(d, fingerprint).is_some()).cloned().collect();
                if let Some(fingerprint) = random.of(&here) {
                    remove_key(d, fingerprint);
                    self.0.remove(fingerprint);
                }
            }
            _ => {}
        }
    }
    /// Once the devices agree: each key nobody deleted is on every device.
    fn check(&self, name: &str, devices: &[Box<TestDevice>]) {
        for d in devices {
            let held: BTreeMap<_, _> = self.0.keys().filter_map(|fingerprint| Some((fingerprint.clone(), private_key(d, fingerprint)?))).collect();
            assert!(held == self.0, "{name}: every private key on every device");
        }
    }
}

/// Three devices edit at random while apart and meet again in a random order, over and over on one library. More join while changes
/// wait, and now and then one is removed, after which the others change the key and go on editing. The device that makes the key may be
/// cut off and stay away until long after another made one. What they cannot settle themselves is chosen at random.
/// `LUNPORT_MERGE_SEED` and `LUNPORT_MERGE_TIMES` run another or a longer sequence.
#[test]
fn any_changes_made_apart_end_in_one_usable_library() {
    let number = |name: &str, default| std::env::var(name).ok().and_then(|value| value.parse().ok()).unwrap_or(default);
    let seed = number("LUNPORT_MERGE_SEED", 20);
    let mut random = Random(seed.max(1));
    let service = Service::automatic();
    super::super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        let mut devices = vec![device("merge-a"), device("merge-b"), device("merge-c")];
        for d in &devices {
            join(&service, d);
        }
        let mut made = 0;
        let (mut passwords, mut keys) = (Passwords::default(), Keys::default());
        let pass = |devices: &[Box<TestDevice>], minutes| {
            super::device_removal::later(&service, &devices.iter().map(|d| &**d).collect::<Vec<_>>(), minutes);
        };
        for time in 0..number("LUNPORT_MERGE_TIMES", 3) {
            let name = format!("seed {seed}, time {time}");
            pass(&devices, 0);
            let leaves = (devices.len() > 3 && random.below(2) == 0).then(|| devices.remove(random.below(devices.len())));
            for (at, d) in devices.iter().enumerate() {
                for _ in 0..random.below(5) {
                    let before = servers(d);
                    edit_at_random(d, &mut random, &mut made);
                    let after = servers(d);
                    passwords.removed.extend(before.into_keys().filter(|id| !after.contains_key(id)));
                    passwords.edit_at_random(d, at, &mut random, made);
                    keys.edit_at_random(d, &mut random, made);
                }
            }
            if devices.len() < 5 && random.below(4) == 0 {
                let later = device(["merge-d", "merge-e"][devices.len() - 3]);
                super::device_removal::later(&service, &[&devices[0], &later], 0);
                join(&service, &later);
                devices.push(later);
            }
            let (mut edits, mut away) = (0, None);
            if let Some(gone) = leaves {
                let at = random.below(devices.len());
                let by = &devices[at];
                // A device that joined just now ended every session; a round signs in again.
                round(by);
                super::device_removal::remove(by, &gone);
                edits = random.below(5);
                if random.below(2) == 0 {
                    service.state.lock().unwrap().lose_stage_response_once = true;
                    super::device_removal::cut_off(by);
                    away = Some(at);
                }
            }
            for turn in 0.. {
                assert!(turn < 140, "{name}: the devices never agree");
                let at = random.below(devices.len());
                if away == Some(at) && turn < 40 {
                    continue;
                }
                // Every look at a test clock moves it on, and a session is granted for five minutes from the time all of them show.
                pass(&devices, 0);
                let d = &devices[at];
                round(d);
                if turn < edits {
                    let before = servers(d);
                    edit_at_random(d, &mut random, &mut made);
                    let after = servers(d);
                    passwords.removed.extend(before.into_keys().filter(|id| !after.contains_key(id)));
                }
                // A choice needs the key, so it waits for the new one.
                if state(d).local.central.unwrap().control.phase == crate::sync::central::client_state::Phase::Rekey {
                    pass(&devices, 6);
                    continue;
                }
                for found in conflicts::review(&d.env()).unwrap().into_iter().filter(|found| found.can_resolve).take(1) {
                    let choice = if found.can_remote && random.below(2) == 0 { Choice::Remote } else { Choice::Local };
                    conflicts::resolve(&d.env(), &found.id, &found.token, choice, None).unwrap_or_else(|e| panic!("{name}: {} {}: {e}", found.kind, found.name));
                    round(d);
                }
                let done = |one: &TestDevice| {
                    let status = controller::status(&one.env()).unwrap();
                    (status.pending, status.conflicts) == (0, 0) && sequence(one) == sequence(d) && quiet(one)
                };
                if devices.iter().all(|one| done(one)) {
                    break;
                }
            }
            for pair in devices.windows(2) {
                agreed(&name, &pair[0], &pair[1]);
            }
            passwords.check(&name, &devices);
            keys.check(&name, &devices);
        }
    });
}
