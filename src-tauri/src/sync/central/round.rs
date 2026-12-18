//! Bounded personal-Vault ciphertext staging. No pre-consent material release or legacy transport.
use super::{
    api::{Api, Reply, VaultResource},
    client_state::Phase,
    controller, joining, library_page,
    rekey::{Checkpoint, Version},
    wire::{invalid, number},
};
use crate::{
    error::AppError,
    sync::{env::SyncEnv, record_runtime},
};
use serde::Deserialize;
use std::time::{Duration, Instant};

/// What stood between this device and its account the last time it asked for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Access {
    #[default]
    Open,
    /// The service did not answer, or could not serve. The next round tries again by itself.
    Offline,
    /// The saved sign-in no longer works. Only a new one helps.
    SignIn,
}
#[derive(Default)]
pub struct Polling {
    pub access: Access,
    pub retry_at: Option<Instant>,
    pub service_retry_at: Option<Instant>,
    pub failures: u32,
    pub requests: usize,
    pub(crate) changes: super::changes::Changes,
    last_completed: Option<Instant>,
    unchanged: u32,
    pub(super) dispatch_cursor: Option<String>,
    /// The encryption key another device is making, as its rotation and how much of it the service holds, and since when it has stood
    /// there.
    pub(super) key_under_way: Option<((String, String), u64)>,
}
impl Polling {
    pub(super) fn limit(&mut self, now: Instant, after: Duration) {
        let deadline = now + after.max(Duration::from_secs(90));
        self.service_retry_at = Some(self.service_retry_at.map_or(deadline, |known| known.max(deadline)));
    }

    pub(crate) fn needs_focus_pull(&self) -> bool {
        !self.changes.online() && self.last_completed.is_none_or(|at| at.elapsed() >= Duration::from_secs(60))
    }

    fn record_round(&mut self, report: &Report) {
        self.last_completed = report.completed.then(Instant::now);
        self.unchanged = if report.completed && report.staged == 0 && !report.pushed {
            self.unchanged.saturating_add(1)
        } else {
            0
        };
    }

    fn idle_delay(&self) -> Duration {
        if self.last_completed.is_none() || self.failures != 0 {
            return Duration::ZERO;
        }
        if self.changes.online() {
            return super::changes::SAFETY_POLL;
        }
        Duration::from_secs(match self.unchanged {
            0 | 1 => 90,
            2 => 300,
            3 => 900,
            _ => 1800,
        })
    }

    /// Notes that the service could not be used for now. One that asks for a pause is there, and is not asked again before its end.
    pub(super) fn unavailable(&mut self) {
        if self.service_retry_at.is_none_or(|deadline| deadline <= Instant::now()) {
            self.access = Access::Offline;
        }
    }
    /// Notes a round that ended with `error`, and how long the next one waits. A network that is away costs the service nothing,
    /// so the wait for it stays at its shortest and changes go up soon after it is back.
    fn failed(&mut self, error: &AppError) {
        if error.may_pass() {
            self.unavailable();
        }
        self.failures = match error {
            AppError::Unreachable(_) => 1,
            _ => self.failures.saturating_add(1),
        };
        let deadline = Instant::now() + crate::sync::relay::backoff_delay(self.failures);
        self.retry_at = Some(self.retry_at.map_or(deadline, |known| known.max(deadline)));
    }
}
#[derive(Default)]
pub struct Report {
    pub requests: usize,
    pub more: bool,
    pub staged: usize,
    pub(super) pushed: bool,
    pub(crate) deferred: bool,
    /// The round pulled every version the library holds, read them into this device's rows, and had nothing left to push: what the
    /// other devices have saved is in this device's library now.
    pub completed: bool,
}
pub fn configured(env: &SyncEnv) -> bool {
    if !controller::enabled() {
        return false;
    }
    let core = env.runtime.core.lock().unwrap();
    core.format == record_runtime::RuntimeFormat::Records
        && core.save_blocked.is_none()
        && core
            .records
            .as_ref()
            .is_some_and(|r| r.local.central.is_some())
}
struct Running<'a>(&'a std::sync::atomic::AtomicBool);
impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}
pub fn cooldown(env: &SyncEnv) -> Duration {
    let core = env.runtime.core.lock().unwrap();
    [core.central_poll.retry_at, core.central_poll.service_retry_at]
        .into_iter()
        .flatten()
        .map(|deadline| deadline.saturating_duration_since(Instant::now()))
        .max()
        .unwrap_or_default()
}
pub fn check_cooldown(env: &SyncEnv) -> Result<(), AppError> {
    // Foreground repair actions must honor HTTP 429, but an earlier local/network
    // failure must not prevent a fresh sign-in from repairing the failed session.
    let limited = env.runtime.core.lock().unwrap().central_poll.service_retry_at
        .is_some_and(|deadline| deadline > Instant::now());
    if limited {
        Err(AppError::Unavailable("The account service requested a cooldown. Local changes are retained; retry after the waiting period.".into()))
    } else {
        Ok(())
    }
}
pub fn next_delay(env: &SyncEnv) -> Duration {
    let core = env.runtime.core.lock().unwrap();
    let base = crate::sync::relay::next_poll_delay(
        1,
        env.runtime
            .focused
            .load(std::sync::atomic::Ordering::SeqCst),
        env.runtime
            .last_activity_ms
            .load(std::sync::atomic::Ordering::SeqCst),
        env.now(),
        core.central_poll.failures,
    )
    .max(Duration::from_secs(90));
    let poll = &core.central_poll;
    let normal = base.max(poll.idle_delay())
        .max(Duration::from_secs(40 * poll.requests.min(64) as u64));
    let delay = poll.changes.reconnect_in().map_or(normal, |retry| normal.min(retry));
    delay.max(core.central_poll.retry_at.map_or(Duration::ZERO, |t| {
        t.saturating_duration_since(Instant::now())
    }))
    .max(core.central_poll.service_retry_at.map_or(Duration::ZERO, |t| {
        t.saturating_duration_since(Instant::now())
    }))
}
pub(crate) fn require_success(env: &SyncEnv, reply: &Reply) -> Result<(), AppError> {
    if reply.status == 429 {
        env.runtime.core.lock().unwrap().central_poll.limit(
            Instant::now(), reply.retry_after.unwrap_or(Duration::from_secs(90)),
        );
    }
    reply.success()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    records: Vec<Version>,
    sequence: String,
    history_hash: String,
    membership_head: String,
    epoch: u64,
    phase: String,
}
/// A round the person asked for. It does not wait out an earlier failure, only a pause the service itself asked for.
pub(super) fn sync_now(env: &SyncEnv) -> Result<Report, AppError> {
    env.runtime.core.lock().unwrap().central_poll.retry_at = None;
    sync_once(env)
}
pub fn sync_once(env: &SyncEnv) -> Result<Report, AppError> {
    if !configured(env) || !cooldown(env).is_zero() {
        return Ok(Report { deferred: true, ..Report::default() });
    }
    if env
        .runtime
        .syncing
        .swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        return Ok(Report { deferred: true, ..Report::default() });
    }
    let running = Running(&env.runtime.syncing);
    let mut report = Report::default();
    let outcome = stage(env, &mut report);
    match &outcome {
        Ok(()) => {
            let mut core = env.runtime.core.lock().unwrap();
            core.central_poll.failures = 0;
            core.central_poll.record_round(&report);
            core.central_poll.requests = report.requests;
            if core
                .central_poll
                .retry_at
                .is_some_and(|t| t <= Instant::now())
            {
                core.central_poll.retry_at = None;
            }
            if core.central_poll.service_retry_at.is_some_and(|t| t <= Instant::now()) {
                core.central_poll.service_retry_at = None;
            }
            if report.requests > 0 {
                core.central_user_action = None;
                core.central_poll.access = Access::Open;
            }
        }
        Err(error) if error.to_string() == crate::sync::runtime::SUPERSEDED => {
            let mut core = env.runtime.core.lock().unwrap();
            core.central_poll.requests = report.requests;
            core.central_poll.record_round(&Report::default());
        }
        Err(error) => {
            let mut core = env.runtime.core.lock().unwrap();
            core.central_poll.requests = report.requests.saturating_add(1).min(32);
            core.central_poll.record_round(&Report::default());
            core.central_poll.failed(error);
            core.central_user_action = Some(error.to_string());
        }
    }
    drop(running);
    env.events.status();
    if outcome.is_ok() && report.more {
        env.events.wake();
    }
    outcome.map(|()| report)
}
fn stage(env: &SyncEnv, report: &mut Report) -> Result<(), AppError> {
    if super::automatic::background(env, report)? {
        return Ok(());
    }
    let state = record_runtime::snapshot(env)?.0;
    if let Some(owner) = state.local.central.as_ref().filter(|w| w.control.cutover) {
        super::initial_transaction::complete_saved(env)?;
        if super::replacement_reconciliation::required(owner) {
            // A replacement's old cache is passive. Rotate only the new selected replica;
            // historical local material remains blocked until the separate reviewed merge.
            if state.local.central_cache_source.is_some() && owner.control.phase == Phase::Rekey {
                report.more = super::rotation_runtime::advance(env, report)?;
                return Ok(());
            }
            if super::migration_flow::background(env, report)? {
                return Ok(());
            }
        }
        // A library in use gets another key once a device was removed. Nothing else of it moves until this device has the key too.
        if owner.control.phase == Phase::Rekey && state.local.central_projection.is_some() {
            let unfinished = super::rotation_runtime::advance(env, report)?;
            let phase = record_runtime::snapshot(env)?.0.local.central.map(|owner| owner.control.phase);
            report.more = unfinished || phase != Some(Phase::Rekey);
            return Ok(());
        }
        return super::active_cycle::run(env, report);
    }
    if super::migration_flow::background(env, report)? {
        return Ok(());
    }
    if !controller::resume(env, false)? {
        return Ok(());
    }
    let start = Instant::now();
    let mut renewed = false;
    loop {
        let (mut records, generation) = record_runtime::snapshot(env)?;
        let before = records.local.central.as_ref().ok_or_else(invalid)?;
        if matches!(
            before.control.phase,
            Phase::Revoked | Phase::SignedOut | Phase::BackupRequired | Phase::Setup
        ) {
            return Ok(());
        }
        if before.control.phase == Phase::Rekey {
            report.more = super::rotation_runtime::advance(env, report)?;
            return Ok(());
        }
        let session = controller::context(env)?;
        let device = session.device.as_ref().ok_or_else(invalid)?;
        let api = Api::new(&before.control.profile.origin)?;
        if before.control.phase == Phase::AwaitingApproval {
            let reply = api.account(device)?;
            report.requests += 1;
            if matches!(reply.status, 401 | 403) && !renewed {
                controller::resume(env, true)?;
                renewed = true;
                continue;
            }
            require_success(env, &reply)?;
            return Ok(());
        }
        if before.replica.is_none() {
            joining::initialize(env)?;
            if record_runtime::snapshot(env)?
                .0
                .local
                .central
                .as_ref()
                .is_none_or(|w| w.replica.is_none())
            {
                return Err(AppError::Other("The saved Vault requires recovery or initialization before synchronization. Local data is retained.".into()));
            }
            continue;
        }
        if before.control.cutover {
            return Err(AppError::Other(
                "This build cannot activate the central library yet. Local data is retained."
                    .into(),
            ));
        }
        let replica = before.replica.as_ref().ok_or_else(invalid)?;
        let reply = api.vault(
            device,
            &replica.vault,
            VaultResource::Records {
                since: replica.checkpoint.sequence,
            },
        )?;
        report.requests += 1;
        if matches!(reply.status, 401 | 403) && !renewed {
            controller::resume(env, true)?;
            renewed = true;
            continue;
        }
        require_success(env, &reply)?;
        let page: Page = reply.decode()?;
        if page.epoch < replica.checkpoint.epoch
            || page.epoch > 65
            || !["ready", "rekey_pending"].contains(&page.phase.as_str())
        {
            return Err(invalid());
        }
        if page.epoch != replica.checkpoint.epoch || page.phase != "ready" {
            records
                .local
                .central
                .as_mut()
                .ok_or_else(invalid)?
                .control
                .phase = Phase::Rekey;
            record_runtime::commit_candidate(env, generation, records)?;
            return Ok(());
        }
        if before.control.highwater.as_ref().map(|h| h.head.as_str())
            != Some(page.membership_head.as_str())
        {
            return Err(invalid());
        }
        let identity = session.identity.as_ref().ok_or_else(invalid)?;
        let chain = before.control.verified_chain()?;
        let wrap = before
            .own_wraps
            .iter()
            .find(|w| number(&w.header.key_epoch, false).ok() == Some(replica.checkpoint.epoch))
            .ok_or_else(invalid)?;
        let author = chain
            .author_at(&wrap.header.membership_head, &wrap.header.author)
            .ok_or_else(invalid)?;
        let keys = wrap.open(&identity.keys, &wrap.header, &author.signing)?;
        let advertised = Checkpoint {
            epoch: page.epoch,
            sequence: number(&page.sequence, true)?,
            history_hash: page.history_hash,
        };
        let verified = library_page::prepare(before, &keys, &page.records, &advertised)?;
        if !verified.publication.is_empty() {
            return Err(invalid());
        }
        let old = replica.checkpoint.sequence;
        let new = verified.next.checkpoint.sequence;
        if new > old {
            report.staged += (new - old) as usize;
            records.local.central.as_mut().ok_or_else(invalid)?.replica = Some(verified.next);
            record_runtime::commit_candidate(env, generation, records)?;
        }
        report.more = new < advertised.sequence;
        if !report.more || report.requests >= 32 || start.elapsed() >= Duration::from_secs(30) {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idle_polls_grow_only_after_empty_completed_rounds_and_a_live_listener_supersedes_them() {
        let mut poll = Polling::default();
        assert!(poll.needs_focus_pull());
        let empty = Report { completed: true, ..Report::default() };
        for delay in [90, 300, 900, 1800, 1800] {
            poll.record_round(&empty);
            assert_eq!(poll.idle_delay(), Duration::from_secs(delay));
            assert!(!poll.needs_focus_pull());
        }
        poll.last_completed = Some(Instant::now() - Duration::from_secs(61));
        assert!(poll.needs_focus_pull());
        let socket = super::super::changes::tests::connected(&mut poll);
        assert!(!poll.needs_focus_pull());
        assert_eq!(poll.idle_delay(), Duration::from_secs(21600));
        drop(socket);
        assert!(poll.needs_focus_pull());
        poll.record_round(&Report { completed: true, staged: 1, ..Report::default() });
        assert_eq!(poll.idle_delay(), Duration::from_secs(90));
        poll.record_round(&empty);
        poll.record_round(&empty);
        poll.record_round(&Report { completed: true, pushed: true, ..Report::default() });
        assert_eq!(poll.idle_delay(), Duration::from_secs(90));
        poll.record_round(&Report { more: true, ..Report::default() });
        assert_eq!(poll.idle_delay(), Duration::ZERO);
    }

    #[test]
    fn a_network_that_is_away_is_tried_again_soon_and_a_failing_service_is_left_alone_for_longer() {
        let mut poll = Polling::default();
        for _ in 0..6 {
            poll.failed(&AppError::Unreachable("no answer".into()));
            assert_eq!(poll.failures, 1);
        }
        for failures in 2..6 {
            poll.failed(&AppError::Unavailable("out of order".into()));
            assert_eq!(poll.failures, failures);
        }
        let wait = poll.retry_at.unwrap().saturating_duration_since(Instant::now());
        assert!(wait > Duration::from_secs(600), "{wait:?}");
        poll.failed(&AppError::Other("another problem".into()));
        assert_eq!(poll.failures, 6);
    }
}
