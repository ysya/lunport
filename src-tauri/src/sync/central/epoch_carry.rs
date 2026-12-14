//! What a device holds of a library in use, carried over when the library gets another encryption key, as it does once a device was
//! removed. The whole history is sealed again version by version: each version keeps its record, its revision, its place and its
//! content, and only its envelope is another. So this device's account of what it last synced stays true once each version it rests
//! on is replaced by the same version of the new history, and its waiting changes stay once they are sealed with the new key. Pure
//! transitions; the rotation publishes them together with the new key.
use super::{
    credentials::DeviceIdentity,
    crypto::{self, VaultKeys},
    payload,
    rekey::{Checkpoint, Version},
    replica::{Base, Draft, Pending},
    rotation,
    trust::VerifiedChain,
    wire::{invalid, number},
    workspace::Workspace,
};
use crate::{error::AppError, sync::records_v3::SyncStateV3};
use std::collections::BTreeMap;

struct Carrier<'a> {
    chain: VerifiedChain,
    keys: &'a VaultKeys,
    identity: &'a DeviceIdentity,
    epoch: u64,
    /// The new history by record and revision.
    rows: BTreeMap<(&'a str, &'a str), &'a Version>,
    /// The content keys this device's drafts were sealed with.
    earlier: BTreeMap<u64, VaultKeys>,
}
impl Carrier<'_> {
    /// The version `old` is, as the new history holds it.
    fn base(&self, old: &Base) -> Result<Base, AppError> {
        let before = &old.version.envelope.header;
        let row = self.rows.get(&(before.record_id.as_str(), old.version.revision.as_str())).ok_or_else(invalid)?;
        let after = &row.envelope.header;
        let author = self.chain.author_at(&after.membership_head, &after.author).ok_or_else(invalid)?;
        if row.sequence != old.version.sequence
            || after.kind != before.kind
            || after.deleted != before.deleted
            || after.operation_id != before.operation_id
            || crypto::hash(&row.envelope.verify(&author.signing)?.open(self.keys)?) != old.content_hash
        {
            return Err(invalid());
        }
        Ok(Base { version: (*row).clone(), content_hash: old.content_hash.clone() })
    }
    /// The change `old` is, sealed with the new key. It is a write of its own: the server never took the one before.
    fn draft(&self, old: &Draft) -> Result<Draft, AppError> {
        let mut header = old.envelope.header.clone();
        let author = self.chain.author_at(&header.membership_head, &header.author).ok_or_else(invalid)?;
        let keys = self.earlier.get(&number(&header.key_epoch, false)?).ok_or_else(invalid)?;
        let content = old.envelope.verify(&author.signing)?.open(keys)?;
        if crypto::hash(&content) != old.content_hash {
            return Err(invalid());
        }
        header.membership_head = self.chain.current().head().into();
        header.key_epoch = self.epoch.to_string();
        header.author = self.identity.id.clone();
        header.operation_id = crypto::random_id(16)?;
        Ok(Draft {
            local_revision: old.local_revision,
            content_hash: old.content_hash.clone(),
            envelope: crypto::seal_record(self.keys, &self.identity.keys, header, &content)?,
        })
    }
}

/// `before` with `activated` as its workspace (`rotation::activate` on `before`'s own, which built it from `rows`, the history sealed
/// with `keys`), and everything else that holds an envelope of the library carried over to the new key.
pub(super) fn carry(
    before: &SyncStateV3,
    activated: Workspace,
    rows: &[Version],
    keys: &VaultKeys,
    identity: &DeviceIdentity,
) -> Result<SyncStateV3, AppError> {
    let ledger = before.local.central_projection.as_ref().ok_or_else(invalid)?;
    let replica = activated.replica.as_ref().ok_or_else(invalid)?;
    let mut earlier = BTreeMap::new();
    let waiting = before.local.central.as_ref().and_then(|owner| owner.replica.as_ref()).ok_or_else(invalid)?;
    let drafts = waiting.pending.values().map(|pending| &pending.latest);
    for draft in drafts.chain(replica.conflicts.values().flatten().map(|conflict| &conflict.local)) {
        let epoch = number(&draft.envelope.header.key_epoch, false)?;
        if let std::collections::btree_map::Entry::Vacant(missing) = earlier.entry(epoch) {
            missing.insert(super::rotation_runtime::open_keys(&activated, identity, epoch)?);
        }
    }
    let carrier = Carrier {
        chain: activated.control.verified_chain()?,
        keys,
        identity,
        epoch: replica.checkpoint.epoch,
        rows: rows.iter().map(|row| ((row.envelope.header.record_id.as_str(), row.revision.as_str()), row)).collect(),
        earlier,
    };
    let mut workspace = activated.clone();
    let replica = workspace.replica.as_mut().ok_or_else(invalid)?;
    for (opaque, pending) in &mut replica.pending {
        let latest = carrier.draft(&pending.latest)?;
        for conflict in replica.conflicts.get_mut(opaque).into_iter().flatten() {
            conflict.local = if conflict.local == pending.latest { latest.clone() } else { carrier.draft(&conflict.local)? };
        }
        pending.latest = latest;
        // Sent before and not in the history: no server takes it under the key of before.
        pending.sent = None;
        pending.claimed = None;
        pending.confirmed = pending.confirmed.as_ref().map(|confirmed| carrier.base(confirmed)).transpose()?;
    }
    for conflict in replica.conflicts.values_mut().flatten() {
        conflict.base = conflict.base.as_ref().map(|base| carrier.base(base)).transpose()?;
        conflict.remote = carrier.base(&conflict.remote)?;
    }
    let sequence = ledger.checkpoint.sequence;
    let checkpoint = Checkpoint {
        epoch: carrier.epoch,
        sequence,
        history_hash: match sequence {
            0 => rotation::ZERO.into(),
            _ => rows.get(sequence as usize - 1).ok_or_else(invalid)?.history_hash.clone(),
        },
    };
    let mut next = before.clone();
    next.local.central_projection = Some(ledger.in_epoch(&workspace, checkpoint, |base| carrier.base(base))?);
    next.local.central = Some(workspace);
    hold_later_edits(before, &mut next, &carrier)?;
    verify(before, &next)?;
    Ok(next)
}
/// A write the new history confirms no longer waits. When its record was changed again since, and that edit is not captured yet, it
/// keeps its place as confirmed: the edit is a change of the version it became, not of the one before.
fn hold_later_edits(before: &SyncStateV3, next: &mut SyncStateV3, carrier: &Carrier) -> Result<(), AppError> {
    let old = before.local.central.as_ref().and_then(|owner| owner.replica.as_ref()).ok_or_else(invalid)?;
    let mut held = next.clone();
    let replica = held.local.central.as_mut().and_then(|owner| owner.replica.as_mut()).ok_or_else(invalid)?;
    let mut written = BTreeMap::new();
    for (opaque, pending) in &old.pending {
        let kind = &pending.latest.envelope.header.kind;
        // Private keys and passwords are captured when they are changed.
        if replica.pending.contains_key(opaque) || matches!(kind.as_str(), "key" | "password") {
            continue;
        }
        let sent = &pending.sent.as_ref().ok_or_else(invalid)?.envelope.header.operation_id;
        let row = carrier.rows.values().find(|row| &row.envelope.header.operation_id == sent).ok_or_else(invalid)?;
        let confirmed = Some(Base { version: (**row).clone(), content_hash: pending.latest.content_hash.clone() });
        replica.pending.insert(opaque.clone(), Pending { latest: carrier.draft(&pending.latest)?, sent: None, claimed: None, confirmed });
        written.insert(opaque.clone(), pending.latest.content_hash.clone());
    }
    if written.is_empty() {
        return Ok(());
    }
    for change in held.local.central_projection.as_ref().ok_or_else(invalid)?.public_changes(&held, carrier.keys)? {
        let opaque = change.identity.opaque(carrier.keys)?;
        if written.get(&opaque) != Some(&crypto::hash(&payload::encode(&change.identity, &change.data)?)) {
            written.remove(&opaque);
        }
    }
    let replica = held.local.central.as_mut().and_then(|owner| owner.replica.as_mut()).ok_or_else(invalid)?;
    replica.pending.retain(|opaque, _| !written.contains_key(opaque));
    *next = held;
    Ok(())
}

/// Whether `after` is `before` with nothing but the library's key changed: the same rows, the same account of what was last synced and
/// the same waiting changes, without those the new history confirms.
pub(super) fn verify(before: &SyncStateV3, after: &SyncStateV3) -> Result<(), AppError> {
    let mut expected = before.clone();
    expected.local.central = after.local.central.clone();
    expected.local.central_projection = after.local.central_projection.clone();
    let replica = |state: &SyncStateV3| state.local.central.as_ref().and_then(|owner| owner.replica.clone()).ok_or_else(invalid);
    let ledger = |state: &SyncStateV3| state.local.central_projection.clone().ok_or_else(invalid);
    let (old, new) = (replica(before)?, replica(after)?);
    let known = new.pending.iter().all(|(opaque, pending)| old.pending.get(opaque).is_some_and(|old| says_the_same(&old.latest, &pending.latest)));
    let confirmed = old.pending.iter().filter(|(opaque, _)| !new.pending.contains_key(*opaque)).all(|(opaque, old)| {
        old.sent.as_ref().is_some_and(|sent| {
            sent.content_hash == old.latest.content_hash && new.current.get(opaque).is_some()
        })
    });
    if &expected != after || !known || !confirmed || !ledger(before)?.same_library(&ledger(after)?) {
        return Err(invalid());
    }
    Ok(())
}
fn says_the_same(one: &Draft, other: &Draft) -> bool {
    let (a, b) = (&one.envelope.header, &other.envelope.header);
    one.local_revision == other.local_revision
        && one.content_hash == other.content_hash
        && (&a.kind, a.deleted, &a.expected_revision) == (&b.kind, b.deleted, &b.expected_revision)
}
