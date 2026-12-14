//! A Host or Group conflict merged into this device's state. Pure transitions; the central dispatch saves an automatic merge, and the
//! review commits a chosen one. `public_merge` holds the rule for two versions that are both there; a deletion against a change is
//! settled here: the change stays, unless it is one a device records by itself.
use super::{
    catalog_merge::Side,
    crypto::{DeviceKeys, VaultKeys},
    notices::{Record, Settled},
    payload::{Data, Identity},
    public_merge,
    replica::{Base, Replica},
    wire::invalid,
};
use crate::{
    error::AppError,
    sync::{
        records_v3::{GroupPayload, HostPayload, SyncStateV3},
        transports,
    },
};

/// What a Host or Group record holds.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Body {
    Deleted,
    Host(HostPayload),
    Group(GroupPayload),
}
impl TryFrom<Data> for Body {
    type Error = AppError;
    fn try_from(data: Data) -> Result<Self, AppError> {
        match data {
            Data::Deleted => Ok(Self::Deleted),
            Data::Host(host) => Ok(Self::Host(host)),
            Data::Group(group) => Ok(Self::Group(group)),
            _ => Err(invalid()),
        }
    }
}
impl From<&Body> for Data {
    fn from(body: &Body) -> Self {
        match body {
            Body::Deleted => Self::Deleted,
            Body::Host(host) => Self::Host(host.clone()),
            Body::Group(group) => Self::Group(group.clone()),
        }
    }
}

/// The three versions of a Host or Group in conflict, opened.
pub(super) struct Versions {
    identity: Identity,
    /// The version this device's change was made on (`projection_capture::basis_of`); `None` when it cannot be read.
    common: Option<Body>,
    local: Body,
    remote: Body,
    remote_base: Base,
    /// The group the host was in was deleted, here or on the other device.
    group_deleted: bool,
}

/// The versions of record `opaque` in conflict, or `None` when it is not a Host or Group in conflict.
pub(super) fn versions(state: &SyncStateV3, keys: &VaultKeys, opaque: &str) -> Result<Option<Versions>, AppError> {
    let ledger = state.local.central_projection.as_ref().ok_or_else(invalid)?;
    let replica = state.local.central.as_ref().and_then(|owner| owner.replica.as_ref()).ok_or_else(invalid)?;
    let (Some(pending), Some(remote_base)) = (replica.pending.get(opaque), replica.current.get(opaque)) else {
        return Ok(None);
    };
    if !replica.conflicts.contains_key(opaque) || !matches!(pending.latest.envelope.header.kind.as_str(), "host" | "group") {
        return Ok(None);
    }
    let local = super::conflicts::open(state, keys, &pending.latest.envelope, &pending.latest.content_hash)?;
    let remote = super::conflicts::open(state, keys, &remote_base.version.envelope, &remote_base.content_hash)?;
    if local.identity != remote.identity {
        return Err(invalid());
    }
    let common = super::projection_capture::basis_of(replica, ledger, opaque)
        .and_then(|basis| super::conflicts::open(state, keys, &basis.version.envelope, &basis.content_hash).ok())
        .and_then(|admitted| Body::try_from(admitted.data).ok());
    let group_deleted = match &common {
        Some(Body::Host(host)) => match &host.group_id {
            Some(id) => deleted(replica, keys, &Identity { kind: "group".into(), id: id.clone(), scope: local.identity.scope.clone() })?,
            None => false,
        },
        _ => false,
    };
    Ok(Some(Versions { identity: local.identity, common, local: local.data.try_into()?, remote: remote.data.try_into()?, remote_base: remote_base.clone(), group_deleted }))
}
fn deleted(replica: &Replica, keys: &VaultKeys, identity: &Identity) -> Result<bool, AppError> {
    let opaque = identity.opaque(keys)?;
    Ok(replica.pending.get(&opaque).is_some_and(|pending| pending.latest.envelope.header.deleted)
        || replica.current.get(&opaque).is_some_and(|current| current.version.envelope.header.deleted))
}

/// What the two versions become.
struct Decision {
    data: Body,
    /// The settings a choice must settle; `data` then holds the synced ones.
    collisions: Vec<&'static str>,
    /// The record stays although one device deleted it.
    kept: bool,
}
impl Versions {
    fn decide(&self, side: Option<Side>) -> Result<Decision, AppError> {
        let settled = |data: Body, collisions| Decision { data, collisions, kept: false };
        let change = match (&self.local, &self.remote) {
            (Body::Deleted, Body::Deleted) => return Ok(settled(Body::Deleted, vec![])),
            (Body::Host(local), Body::Host(remote)) => {
                let common = match &self.common {
                    Some(Body::Host(common)) => Some(common),
                    _ => None,
                };
                let merged = public_merge::host(common, local, remote, side);
                return Ok(settled(Body::Host(merged.value), merged.collisions));
            }
            (Body::Group(local), Body::Group(remote)) => {
                let common = match &self.common {
                    Some(Body::Group(common)) => Some(common),
                    _ => None,
                };
                let merged = public_merge::group(common, local, remote, side);
                return Ok(settled(Body::Group(merged.value), merged.collisions));
            }
            (change, Body::Deleted) | (Body::Deleted, change) => change,
            _ => return Err(invalid()),
        };
        let chosen = side.map(|side| if side == Side::Local { &self.local } else { &self.remote });
        let stays = match (&self.common, change) {
            (Some(Body::Host(common)), Body::Host(edited)) => !public_merge::only_automatic(common, edited, self.group_deleted),
            (Some(common), edited) => common != edited,
            (None, _) => true,
        };
        Ok(match chosen {
            Some(data) => settled(data.clone(), vec![]),
            None if stays => Decision { data: change.clone(), collisions: vec![], kept: true },
            None => settled(Body::Deleted, vec![]),
        })
    }
    /// Both versions as a choice would leave the record, so that a review shows only what the choice decides; `None` when the record
    /// merges by itself, or one side deleted it.
    pub(super) fn choices(&self) -> Result<Option<(Body, Body)>, AppError> {
        if matches!(self.local, Body::Deleted) || matches!(self.remote, Body::Deleted) || self.decide(None)?.collisions.is_empty() {
            return Ok(None);
        }
        Ok(Some((self.decide(Some(Side::Local))?.data, self.decide(Some(Side::Remote))?.data)))
    }
}

pub(super) struct Merged {
    pub state: SyncStateV3,
    pub kept: Option<Settled>,
}

/// Merges the Host or Group `opaque` in conflict with `side` settling what both devices changed; `None` when it is not in conflict, or
/// without a side when something is left to choose. The merged record is written to this device's rows, and its pending draft becomes
/// the merged record written against the synced version and confirmed on it, so the capture after it raises no new conflict
/// (`conflicts::retire_conflict`). A merge that equals the synced version leaves nothing to send.
pub(super) fn apply(state: &SyncStateV3, keys: &VaultKeys, signer: &DeviceKeys, opaque: &str, side: Option<Side>, now: u64) -> Result<Option<Merged>, AppError> {
    let Some(versions) = versions(state, keys, opaque)? else {
        return Ok(None);
    };
    let Decision { data, collisions, kept } = versions.decide(side)?;
    if !collisions.is_empty() {
        return Ok(None);
    }
    let mut next = if data == versions.local { state.clone() } else { super::conflicts::write_row(state, &versions.identity, &Data::from(&data), now)? };
    let kept = kept.then(|| keep(&mut next, state, keys, signer, &versions, &data, now));
    let draft = (data != versions.remote).then(|| Data::from(&data));
    let state = super::conflicts::retire_conflict(next, keys, signer, opaque, draft.as_ref().map(|draft| (&versions.identity, draft)), &versions.remote_base)?;
    Ok(Some(Merged { state, kept }))
}

/// Deleting a host takes its route and its saved password out of the library, so a host that stays gets them back; a route this device
/// still has goes into the library again once the Catalog without it has been read. One that cannot be restored, such as a route the
/// library has no room for, stays out; the host itself is kept.
fn keep(next: &mut SyncStateV3, before: &SyncStateV3, keys: &VaultKeys, signer: &DeviceKeys, versions: &Versions, data: &Body, now: u64) -> Settled {
    let deleted_here = matches!(versions.local, Body::Deleted);
    let (record, name) = match data {
        Body::Host(host) => {
            let id = &versions.identity.id;
            let synced = || before.local.central_projection.as_ref()?.catalog.transports.iter().find(|route| &route.host_id == id).cloned();
            let restored = if deleted_here {
                synced().filter(|_| transports::get(next, id).is_none()).map(|route| transports::set(next, id, None, Some(route), now))
            } else {
                transports::get(next, id).map(|route| transports::keep_on_this_device(next, route, now))
            };
            if let Some(Ok(restored)) = restored {
                *next = restored;
            }
            if let Ok(restored) = super::passwords::keep_with_host(next, keys, signer, &versions.identity) {
                *next = restored;
            }
            (Record::Host, host.alias.clone())
        }
        Body::Group(group) => (Record::Group, group.name.clone()),
        Body::Deleted => (Record::Host, versions.identity.id.clone()),
    };
    Settled::Kept { record, name, deleted_here }
}

/// The automatic merge: `state` captured, with every Host and Group conflict merged that needs no choice and whose refused write can
/// no longer commit (`conflicts::settled`), and what to tell the person about it. `None` when nothing merges, and in a library whose
/// writes are blocked: a conflict then waits for the review or a later round. A record whose merge fails waits too, so the rest of
/// the library keeps syncing.
pub(super) fn merge_automatically(state: &SyncStateV3, keys: &VaultKeys, signer: &DeviceKeys, now: u64) -> Result<Option<(Box<SyncStateV3>, Vec<Settled>)>, AppError> {
    if crate::sync::records_v3::account_writes_blocked(state) {
        return Ok(None);
    }
    let mut next = Box::new(super::capture_public(state, keys, signer)?);
    let held: Vec<String> = replica(&next)?.conflicts.keys().cloned().collect();
    let (mut merged, mut kept) = (false, vec![]);
    for opaque in held {
        if !super::conflicts::settled(replica(&next)?, &opaque)? {
            continue;
        }
        if let Ok(Some(one)) = apply(&next, keys, signer, &opaque, None, now) {
            *next = one.state;
            kept.extend(one.kept);
            merged = true;
        }
    }
    Ok(merged.then_some((next, kept)))
}
fn replica(state: &SyncStateV3) -> Result<&Replica, AppError> {
    state.local.central.as_ref().and_then(|owner| owner.replica.as_ref()).ok_or_else(invalid)
}
