//! The changes of this device the server has not taken, put right before each push. A change is signed for the membership of its day
//! and for the version it changes, and the server takes no other: one made before another device joined is signed again here, whatever
//! its record, so that no change waits for good. Pure transitions; the central dispatch saves them.
use super::{
    conflicts,
    crypto::{DeviceKeys, VaultKeys},
    passwords,
    payload::Identity,
    replica::Replica,
    wire::invalid,
};
use crate::{error::AppError, sync::records_v3::SyncStateV3};

/// `state` with every waiting change fit to be sent, or `None` when each of them is. Only for a caller that has just read the whole
/// library under this device's current membership, as a round does before it pushes: a change sent under an earlier membership and not
/// in the library by then was never taken and never will be, so it need not be sent again exactly as it was.
pub(super) fn refresh(state: &SyncStateV3, keys: &VaultKeys, signer: &DeviceKeys) -> Result<Option<SyncStateV3>, AppError> {
    let chain = state.local.central.as_ref().ok_or_else(invalid)?.control.verified_chain()?;
    let head = chain.current().head();
    let mut next = state.clone();
    let waiting: Vec<String> = replica(state)?.pending.keys().cloned().collect();
    for opaque in waiting {
        let replica = next.local.central.as_mut().and_then(|owner| owner.replica.as_mut()).ok_or_else(invalid)?;
        let pending = replica.pending.get_mut(&opaque).ok_or_else(invalid)?;
        if pending.sent.as_ref().is_some_and(|sent| sent.envelope.header.membership_head != head) && pending.claimed.is_none() {
            pending.sent = None;
        }
        if pending.sent.is_some() {
            continue;
        }
        if needless(state, replica, keys, &opaque)? {
            replica.pending.remove(&opaque);
            replica.conflicts.remove(&opaque);
        } else if !replica.conflicts.contains_key(&opaque) {
            sign_again(state, replica, &chain, keys, signer, &opaque)?;
        }
    }
    Ok((&next != state).then_some(next))
}
fn replica(state: &SyncStateV3) -> Result<&Replica, AppError> {
    state.local.central.as_ref().and_then(|owner| owner.replica.as_ref()).ok_or_else(invalid)
}
/// Whether the library needs the waiting change no more: a password it already holds as it is here, which two devices saved or removed
/// apart, or the private part of a key that has been deleted since.
fn needless(state: &SyncStateV3, replica: &Replica, keys: &VaultKeys, opaque: &str) -> Result<bool, AppError> {
    let latest = &replica.pending.get(opaque).ok_or_else(invalid)?.latest;
    let read = |current: &super::replica::Base| conflicts::open(state, keys, &current.version.envelope, &current.content_hash);
    match latest.envelope.header.kind.as_str() {
        "password" => {
            let Some(current) = replica.current.get(opaque) else {
                return Ok(false);
            };
            let local = conflicts::open(state, keys, &latest.envelope, &latest.content_hash)?;
            Ok(passwords::same(&local.data, &read(current)?.data))
        }
        "key" => {
            let id = conflicts::open(state, keys, &latest.envelope, &latest.content_hash)?.identity.id;
            let public = Identity { kind: "keyslot".into(), id, scope: None }.opaque(keys)?;
            Ok(!replica.pending.contains_key(&public)
                && replica.current.get(&public).is_some_and(|current| current.version.envelope.header.deleted))
        }
        _ => Ok(false),
    }
}
/// Signs the waiting change `opaque` again when the membership or the version it changes is another by now. Its content and its place
/// among this device's changes stay (`Replica::enqueue`). It is in no conflict, so what changed the version since left its content as it
/// was.
fn sign_again(
    state: &SyncStateV3,
    replica: &mut Replica,
    chain: &super::trust::VerifiedChain,
    keys: &VaultKeys,
    signer: &DeviceKeys,
    opaque: &str,
) -> Result<(), AppError> {
    let latest = replica.pending.get(opaque).ok_or_else(invalid)?.latest.clone();
    let mut header = latest.envelope.header.clone();
    let version = replica.current.get(opaque).map_or("0", |current| current.version.revision.as_str());
    if header.membership_head == chain.current().head() && header.expected_revision == version {
        return Ok(());
    }
    let admitted = conflicts::open(state, keys, &latest.envelope, &latest.content_hash)?;
    header.membership_head = chain.current().head().into();
    replica.enqueue(chain, keys, signer, latest.local_revision, header, &super::payload::encode(&admitted.identity, &admitted.data)?)
}
