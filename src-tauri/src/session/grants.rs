//! One Privileged Access Manager grant request at a time for each grant that several connections may need at once.
//! The in-app terminal reconnects every prod tab when the network returns, a saved tunnel and a tab start together:
//! the first connection to need a grant asks the person and requests it; the others wait for how that comes out instead of asking again.
//! A gate is keyed by what names the grant (profile and account, project, location, entitlement) and lives as long as the request; a connection that
//! needs the grant after the request came out finds no gate and leads anew (a grant that is active never gets this far: `prepare` passes).
//!
//! The steps of a request are here too, so that a saved host and a saved database take the same ones: the look for a grant in flight
//! (`current_grant`), the question in Lunport's window with the request that follows it (`ask_and_request`, `request_active_grant`),
//! and the waits both share.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use super::auth::{Owner, Reply};
use super::connect::{local_hhmm, CancelToken};
use super::directory::{GrantNeed, GrantReceipt};
use super::protocol::{GrantAnswer, GrantPrompt, QuestionKind};
use crate::gcp::pam::{self, EntitlementName};
use crate::gcp::rest::{GcpClient, GcpError};
use crate::gcp::GoogleIdentity;
use crate::sync::transports::PamCheck;

/// How long the person has to answer the Request-a-grant question: five minutes, the window's own limit.
const GRANT_QUESTION_WAIT: Duration = Duration::from_secs(300);
/// How long a connection waits for another connection's grant request to come out: the question, the request and the minute of
/// polling for the grant to become active, with room.
const GATE_WAIT: Duration = Duration::from_secs(7 * 60);
/// How often a requested grant is read back while it activates.
pub(crate) const POLL_EVERY: Duration = Duration::from_secs(2);
/// How long a requested grant is given to become active.
pub(crate) const ACTIVE_WITHIN: Duration = Duration::from_secs(60);
/// How long after it was given a grant still counts as recent: the service that checks it may not have seen it yet (IAP can take about
/// 1½ minutes to see one).
const RECENT_GRANT: Duration = Duration::from_secs(120);

/// What names a grant: the connections that need the same one share a gate.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GateKey {
    pub google: GoogleIdentity,
    pub project: String,
    pub location: String,
    pub entitlement: String,
}

impl GateKey {
    /// The key of the grant on the entitlement `entitlement` (its id, as a route lists it, not its full name) in `location` of `project`,
    /// for `google`, the profile's account. Whatever asks for that grant, a host or a database, names it through here.
    pub fn new(google: &GoogleIdentity, project: &str, location: &str, entitlement: &str) -> GateKey {
        GateKey { google: google.clone(), project: project.to_string(), location: location.to_string(), entitlement: entitlement.to_string() }
    }

    pub fn of(need: &GrantNeed) -> GateKey {
        GateKey::new(&need.google, &need.project, &need.location, &need.entitlement)
    }
}

/// How a request came out, for the connections that waited on it: the grant, or why there is none.
pub type Outcome = Result<GrantReceipt, NoGrant>;

/// Why a request gave no grant: the sentence the connection that asked failed with, and how the person ended its question when they
/// said no or let it time out. The connections that waited on it share that question, so the person's answer is theirs too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoGrant {
    pub sentence: String,
    pub declined: Option<Declined>,
}

impl NoGrant {
    /// A request that gave no grant for a reason of its own, not the person's.
    pub fn said(sentence: impl Into<String>) -> NoGrant {
        NoGrant { sentence: sentence.into(), declined: None }
    }
}

/// A grant question the person said no to (`Cancelled`) or left until its deadline (`TimedOut`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Declined {
    Cancelled,
    TimedOut,
}

impl Declined {
    /// How `reply` ended a question, when the person said no or did not answer.
    pub fn of(reply: &Reply) -> Option<Declined> {
        match reply {
            Reply::Cancelled => Some(Declined::Cancelled),
            Reply::TimedOut => Some(Declined::TimedOut),
            Reply::Answer(_) | Reply::Gone => None,
        }
    }

    pub fn reply(self) -> Reply {
        match self {
            Declined::Cancelled => Reply::Cancelled,
            Declined::TimedOut => Reply::TimedOut,
        }
    }
}

#[derive(Default)]
struct Gate {
    outcome: Mutex<Option<Outcome>>,
    settled: Condvar,
    waiting: AtomicUsize,
}

/// The gates of one app: one for each grant a connection is requesting right now.
#[derive(Default)]
pub struct GrantGates {
    gates: Mutex<HashMap<GateKey, Arc<Gate>>>,
}

/// What `enter` gives a connection: the lead, who asks and requests and then settles the gate for the others, or the outcome the lead
/// settled.
pub enum Entry<'a> {
    Lead(Lease<'a>),
    Outcome(Outcome),
}

/// The lead's hold on a gate: `settle` it with how the request came out. A lease dropped unsettled (a panic on the way) settles the gate
/// with a sentence of its own, so that nobody waits on it.
pub struct Lease<'a> {
    gates: &'a GrantGates,
    key: GateKey,
    gate: Arc<Gate>,
    settled: bool,
}

/// The sentence a connection gets when the lead's request took longer than `wait`.
pub const TOO_LONG: &str = "Another connection's grant request did not finish in time; connect again.";
const UNSETTLED: &str = "The grant request did not finish; connect again.";
/// What a connection that was cancelled while it waited is told.
pub(crate) const CANCELLED: &str = "The connection was cancelled.";

impl GrantGates {
    /// Takes the gate of `key`: the first connection to come gets `Lead`; every later one waits until the lead settles the gate, `cancel`
    /// is set or `wait` has passed, and gets the `Outcome` (a sentence, in the latter two cases; a cancelled connection checks `cancel`
    /// itself).
    pub fn enter(&self, key: GateKey, cancel: &CancelToken, wait: Duration) -> Entry<'_> {
        let gate = {
            let mut gates = locked(&self.gates);
            match gates.get(&key) {
                Some(gate) => Arc::clone(gate),
                None => {
                    let gate = Arc::new(Gate::default());
                    gates.insert(key.clone(), Arc::clone(&gate));
                    return Entry::Lead(Lease { gates: self, key, gate, settled: false });
                }
            }
        };
        gate.waiting.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now() + wait;
        let mut outcome = locked(&gate.outcome);
        let result = loop {
            if let Some(outcome) = outcome.as_ref() {
                break outcome.clone();
            }
            if cancel.is_cancelled() {
                break Err(NoGrant::said(CANCELLED));
            }
            let now = Instant::now();
            if now >= deadline {
                break Err(NoGrant::said(TOO_LONG));
            }
            // Woken by the lead, or every so often to look at `cancel`.
            let (guard, _) = gate.settled.wait_timeout(outcome, (deadline - now).min(Duration::from_millis(250))).unwrap_or_else(PoisonError::into_inner);
            outcome = guard;
        };
        drop(outcome);
        gate.waiting.fetch_sub(1, Ordering::SeqCst);
        Entry::Outcome(result)
    }

    /// Gets the grant `key` names through its gate, so that connections needing the same grant at once ask the person once: the one that
    /// leads runs `request` (it asks the person and requests the grant, `ask_and_request`) and settles the gate, the others take its
    /// outcome, and the person's no or no answer to the lead's question as their own: they share the question, so a waiting connection
    /// tells its `owner` (`Owner::answered_elsewhere`). `refusal` is what the others are told when the lead went away before the grant was
    /// had: that is nothing to them, and how to request a grant themselves is.
    pub(crate) fn obtain<E: GrantFailure>(
        &self,
        key: GateKey,
        owner: &dyn Owner,
        cancel: &CancelToken,
        refusal: &str,
        request: impl FnOnce() -> Result<GrantReceipt, (E, Option<Declined>)>,
    ) -> Result<(), E> {
        match self.enter(key, cancel, GATE_WAIT) {
            Entry::Lead(lease) => {
                let outcome = request();
                // The others are told what went wrong, unless it was this connection going away: that is nothing to them, and the refusal
                // (how to request a grant themselves) is.
                let for_the_others = match &outcome {
                    Ok(receipt) => Ok(receipt.clone()),
                    Err(_) if cancel.is_cancelled() => Err(NoGrant::said(refusal)),
                    Err((failure, declined)) => Err(NoGrant { sentence: failure.sentence(), declined: *declined }),
                };
                lease.settle(for_the_others);
                outcome.map(|_| ()).map_err(|(failure, _)| failure)
            }
            Entry::Outcome(Ok(_)) => Ok(()),
            Entry::Outcome(Err(no_grant)) => {
                if let Some(declined) = no_grant.declined {
                    owner.answered_elsewhere(QuestionKind::Grant, &declined.reply());
                }
                Err(E::waited_on(no_grant.sentence))
            }
        }
    }

    /// How many connections are waiting on a lead right now.
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        locked(&self.gates).values().map(|gate| gate.waiting.load(Ordering::SeqCst)).sum()
    }

    /// Gates for a test's connector: shared by every test, which is fine while a test's grants have a project of their own.
    #[cfg(test)]
    pub fn for_tests() -> &'static GrantGates {
        static GATES: std::sync::OnceLock<GrantGates> = std::sync::OnceLock::new();
        GATES.get_or_init(GrantGates::default)
    }
}

impl Lease<'_> {
    /// How the request came out: the gate is taken down (a connection that needs the grant from now on leads anew) and everyone waiting
    /// on it gets `outcome`.
    pub fn settle(mut self, outcome: Outcome) {
        self.finish(outcome);
    }

    fn finish(&mut self, outcome: Outcome) {
        if self.settled {
            return;
        }
        self.settled = true;
        {
            let mut gates = locked(&self.gates.gates);
            if gates.get(&self.key).is_some_and(|gate| Arc::ptr_eq(gate, &self.gate)) {
                gates.remove(&self.key);
            }
        }
        *locked(&self.gate.outcome) = Some(outcome);
        self.gate.settled.notify_all();
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.finish(Err(NoGrant::said(UNSETTLED)));
    }
}

/// A failure to get a grant, as the connections that waited on its request are told of it (`GrantGates::obtain`).
pub(crate) trait GrantFailure {
    /// The sentence the connections waiting on the request are told when it failed with this.
    fn sentence(&self) -> String;
    /// The failure of a connection that waited on a request that failed with `sentence`.
    fn waited_on(sentence: String) -> Self;
}

impl GrantFailure for String {
    fn sentence(&self) -> String {
        self.clone()
    }

    fn waited_on(sentence: String) -> String {
        sentence
    }
}

/// A grace for a service that is slow to see a new grant: for how long after a grant became active a refusal that the grant's absence
/// may explain is tried again rather than reported (IAP can take about 1½ minutes to see a grant), and how long between tries.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Grace {
    pub span: Duration,
    pub step: Duration,
}

impl Default for Grace {
    fn default() -> Grace {
        Grace { span: Duration::from_secs(120), step: Duration::from_secs(10) }
    }
}

/// Waits `span`, looking at `cancel` every so often: `false` when the connection was cancelled meanwhile.
pub(crate) fn pause(cancel: &CancelToken, span: Duration) -> bool {
    let end = Instant::now() + span;
    loop {
        if cancel.is_cancelled() {
            return false;
        }
        let now = Instant::now();
        if now >= end {
            return true;
        }
        std::thread::sleep((end - now).min(Duration::from_millis(250)));
    }
}

/// How long the Request-a-grant window waits for the entitlement's maximum before it opens without it.
pub(crate) const MAX_LOOKUP_WAIT: Duration = Duration::from_secs(3);

/// The longest grant Privileged Access Manager lets `who` request on the entitlement `name` (its full name), as its search for
/// entitlements the caller may request states it. `None` when the name is not an entitlement's, the search fails or finds nothing that
/// says, or it has not answered within `wait`: the search goes on by itself on a thread of its own, and its late answer is dropped.
pub(crate) fn entitlement_max_secs(gcp: Arc<dyn GcpClient>, who: &GoogleIdentity, name: &str, wait: Duration) -> Option<u32> {
    let parts = EntitlementName::parse(name)?;
    let scope = format!("{}/locations/{}", parts.parent, parts.location);
    let (who, name) = (who.clone(), name.to_string());
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let found = gcp.search_entitlements(&who, &scope).ok().and_then(|found| found.into_iter().find(|info| info.name == name));
        let _ = tx.send(found.and_then(|info| info.max_duration_secs));
    });
    rx.recv_timeout(wait).ok().flatten()
}

/// The lead's part of a grant request: asks the person for a justification and a length (Lunport's Request-a-grant window, five
/// minutes), has `request` ask for the grant with what they answered, and tells them what was got. Cancel, no answer in time, a client
/// that went away or an answer that is not one end with `refused`, and with the person's no or no answer (`Declined`), which
/// `GrantGates::obtain` passes on to the connections that waited on the question; a failed request carries none. Blocks until the person
/// has answered and the grant is had.
pub(crate) fn ask_and_request<E>(
    owner: &dyn Owner,
    prompt: &GrantPrompt,
    refused: impl FnOnce() -> E,
    request: impl FnOnce(&GrantAnswer) -> Result<GrantReceipt, E>,
) -> Result<GrantReceipt, (E, Option<Declined>)> {
    let answer = match owner.ask(QuestionKind::Grant, &prompt.to_text(), true, Some(Instant::now() + GRANT_QUESTION_WAIT)) {
        // An answer above the entitlement's maximum is not one: the window does not let it be sent, and PAM would refuse it.
        Reply::Answer(text) => GrantAnswer::decode(&text).filter(|answer| prompt.max_minutes.is_none_or(|max| answer.minutes <= max)).ok_or(None),
        reply => Err(Declined::of(&reply)),
    };
    let answer = answer.map_err(|declined| (refused(), declined))?;
    let receipt = request(&answer).map_err(|failure| (failure, None))?;
    owner.host_key_notice(&format!(
        "Requested a {}-minute {} grant on {}; active until {}.",
        answer.minutes,
        prompt.entitlement,
        prompt.project,
        local_hhmm(receipt.active_until)
    ));
    Ok(receipt)
}

/// Requests the grant on `place` (or takes the one already in flight there: PAM refuses a second request with the same scope), waits
/// for it to become active, and answers when it was given and when it ends. `entitlement` is the id the receipt names. `remember` is
/// told once a request was made. A grant that waits for an approver is a failure: a connection does not wait for one. Blocks while it
/// polls, at most `wait`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn request_active_grant(
    gcp: &dyn GcpClient,
    place: &pam::Entitlement<'_>,
    entitlement: &str,
    justification: &str,
    duration_secs: u32,
    remember: &dyn Fn(),
    cancel: &CancelToken,
    poll_every: Duration,
    wait: Duration,
) -> Result<GrantReceipt, pam::RequestError> {
    let grant = pam::request_and_wait(gcp, place, justification, duration_secs, remember, poll_every, wait, &|| cancel.is_cancelled(), false)?;
    let (granted_at, active_until) = pam::active_span(&grant, SystemTime::now(), duration_secs);
    Ok(GrantReceipt { entitlement: entitlement.to_string(), granted_at, active_until })
}

/// The grant an account holds in flight on a route's entitlements, as a connection needs to know it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CurrentGrant {
    /// When the freshest grant in flight was given, as this computer counts it (`pam::granted_at`); `None` for a grant PAM did not date.
    pub granted_at: Option<SystemTime>,
    /// Whether it was given within `RECENT_GRANT` of `now`.
    pub recent: bool,
    /// When its access ends (`pam::active_span`: its own times, else the length it was requested for, else the route's default length);
    /// `None` for a grant PAM did not date.
    pub until: Option<SystemTime>,
}

/// The first of the route's entitlements (`pam`, in `project`) that `who` holds a grant in flight on, and what the freshest of that
/// entitlement's grants says; `None` when no entitlement has one. The freshest in-flight grant dates it: one still activating, or timed
/// by a clock ahead of this one, is as fresh as `now`. Blocks on a Google call for each entitlement it looks at.
pub(crate) fn current_grant(gcp: &dyn GcpClient, who: &GoogleIdentity, project: &str, pam: &PamCheck, now: SystemTime) -> Result<Option<CurrentGrant>, GcpError> {
    for entitlement in &pam.entitlements {
        let name = EntitlementName::in_project(project, &pam.location, entitlement).full();
        let grants = gcp.grants(who, &name)?;
        let current = pam::in_flight(&grants);
        if current.is_empty() {
            continue;
        }
        let freshest = current.iter().filter_map(|grant| pam::granted_at(grant, now).map(|at| (at, *grant))).max_by_key(|(at, _)| *at);
        let granted_at = freshest.map(|(at, _)| at);
        let recent = granted_at.is_some_and(|granted| now.duration_since(granted).map_or(true, |age| age <= RECENT_GRANT));
        let until = freshest.map(|(_, grant)| pam::active_span(grant, now, pam.duration_secs).1);
        return Ok(Some(CurrentGrant { granted_at, recent, until }));
    }
    Ok(None)
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::HostId;
    use std::time::SystemTime;

    fn key(project: &str) -> GateKey {
        GateKey { google: GoogleIdentity::default(), project: project.into(), location: "global".into(), entitlement: "prod-operate".into() }
    }

    fn receipt() -> GrantReceipt {
        let now = SystemTime::now();
        GrantReceipt { entitlement: "prod-operate".into(), granted_at: now, active_until: now + Duration::from_secs(1800) }
    }

    #[test]
    fn the_first_leads_the_others_wait_for_its_outcome_and_the_next_one_leads_anew() {
        let gates = GrantGates::default();
        let cancel = CancelToken::default();
        let Entry::Lead(lease) = gates.enter(key("p"), &cancel, Duration::from_secs(5)) else { panic!("the first leads") };
        let outcome = std::thread::scope(|scope| {
            let waiter = scope.spawn(|| gates.enter(key("p"), &cancel, Duration::from_secs(5)));
            let end = Instant::now() + Duration::from_secs(3);
            while gates.waiting() == 0 {
                assert!(Instant::now() < end, "the second waits");
                std::thread::sleep(Duration::from_millis(2));
            }
            lease.settle(Ok(receipt()));
            waiter.join().unwrap()
        });
        assert!(matches!(outcome, Entry::Outcome(Ok(_))));
        assert_eq!(gates.waiting(), 0);
        assert!(matches!(gates.enter(key("p"), &cancel, Duration::from_secs(5)), Entry::Lead(_)), "the gate is gone with the outcome");
        assert!(matches!(gates.enter(key("q"), &cancel, Duration::from_secs(5)), Entry::Lead(_)), "another grant has a gate of its own");
    }

    #[test]
    fn a_dropped_lease_a_cancelled_wait_and_a_long_wait_each_end_with_a_sentence() {
        let gates = GrantGates::default();
        let cancel = CancelToken::default();
        let Entry::Lead(lease) = gates.enter(key("dropped"), &cancel, Duration::from_secs(5)) else { panic!() };
        drop(lease);
        assert!(matches!(gates.enter(key("dropped"), &cancel, Duration::from_secs(5)), Entry::Lead(_)), "a dropped lease takes its gate down");
        let Entry::Lead(_lead) = gates.enter(key("slow"), &cancel, Duration::from_secs(5)) else { panic!() };
        assert!(matches!(gates.enter(key("slow"), &cancel, Duration::from_millis(20)), Entry::Outcome(Err(no)) if no == NoGrant::said(TOO_LONG)));
        let cancelled = CancelToken::default();
        cancelled.cancel();
        assert!(matches!(gates.enter(key("slow"), &cancelled, Duration::from_secs(5)), Entry::Outcome(Err(no)) if no == NoGrant::said(CANCELLED)));
        assert_eq!(gates.waiting(), 0);
        let _ = HostId::from("unused");
    }

    /// A Privileged Access Manager that only searches entitlements: what it finds, an error, or an answer after `delay`.
    struct Search {
        found: Result<Vec<pam::EntitlementInfo>, ()>,
        delay: Duration,
        scopes: Mutex<Vec<String>>,
    }

    impl GcpClient for Search {
        fn login_profile(&self, _: &crate::gcp::GoogleIdentity, _: &str) -> Result<crate::gcp::oslogin::LoginProfile, GcpError> {
            unreachable!()
        }
        fn import_ssh_public_key(&self, _: &crate::gcp::GoogleIdentity, _: &str, _: &str) -> Result<crate::gcp::oslogin::LoginProfile, GcpError> {
            unreachable!()
        }
        fn grants(&self, _: &crate::gcp::GoogleIdentity, _: &str) -> Result<Vec<pam::Grant>, GcpError> {
            unreachable!()
        }
        fn create_grant(&self, _: &crate::gcp::GoogleIdentity, _: &str, _: u32, _: &str) -> Result<pam::Grant, GcpError> {
            unreachable!()
        }
        fn get_grant(&self, _: &crate::gcp::GoogleIdentity, _: &str) -> Result<pam::Grant, GcpError> {
            unreachable!()
        }
        fn search_entitlements(&self, _: &crate::gcp::GoogleIdentity, scope: &str) -> Result<Vec<pam::EntitlementInfo>, GcpError> {
            self.scopes.lock().unwrap().push(scope.to_string());
            std::thread::sleep(self.delay);
            self.found.clone().map_err(|()| GcpError::Http { api: "Privileged Access Manager", status: 500 })
        }
    }

    const OPERATE: &str = "projects/acme-prod-123456/locations/global/entitlements/prod-operate";

    fn search(found: Result<Vec<pam::EntitlementInfo>, ()>, delay: Duration) -> Arc<Search> {
        Arc::new(Search { found, delay, scopes: Mutex::new(vec![]) })
    }

    fn info(name: &str, max: Option<u32>) -> pam::EntitlementInfo {
        pam::EntitlementInfo { name: name.into(), max_duration_secs: max, needs_approval: false, roles: vec![] }
    }

    #[test]
    fn the_maximum_is_the_searched_entitlements_or_none() {
        let wait = Duration::from_secs(2);
        let found = search(Ok(vec![info(&OPERATE.replace("operate", "admin"), Some(600)), info(OPERATE, Some(3600))]), Duration::ZERO);
        assert_eq!(entitlement_max_secs(found.clone(), &GoogleIdentity::default(), OPERATE, wait), Some(3600));
        assert_eq!(found.scopes.lock().unwrap().as_slice(), ["projects/acme-prod-123456/locations/global"]);
        assert_eq!(entitlement_max_secs(search(Ok(vec![info(OPERATE, None)]), Duration::ZERO), &GoogleIdentity::default(), OPERATE, wait), None);
        assert_eq!(entitlement_max_secs(search(Ok(vec![]), Duration::ZERO), &GoogleIdentity::default(), OPERATE, wait), None);
        assert_eq!(entitlement_max_secs(search(Err(()), Duration::ZERO), &GoogleIdentity::default(), OPERATE, wait), None);
        assert_eq!(entitlement_max_secs(search(Ok(vec![]), Duration::ZERO), &GoogleIdentity::default(), "not a name", wait), None);
        let slow = search(Ok(vec![info(OPERATE, Some(3600))]), Duration::from_millis(500));
        let started = Instant::now();
        assert_eq!(entitlement_max_secs(slow, &GoogleIdentity::default(), OPERATE, Duration::from_millis(50)), None);
        assert!(started.elapsed() < Duration::from_millis(300), "a slow search is not waited out");
        assert_eq!(MAX_LOOKUP_WAIT, Duration::from_secs(3));
    }

    #[test]
    fn an_answer_above_the_entitlements_maximum_is_refused() {
        let prompt = GrantPrompt {
            project: "acme-prod-123456".into(),
            entitlement: "prod-operate".into(),
            minutes: 30,
            justification: None,
            max_minutes: Some(60),
            suggested: None,
        };
        let requested = Mutex::new(vec![]);
        let request = |answer: &GrantAnswer| {
            requested.lock().unwrap().push(answer.minutes);
            Ok::<_, String>(receipt())
        };
        let over = ask_and_request(&crate::session::testing::FakeOwner::typing(&["61\nrestart app-api"]), &prompt, || "refused".to_string(), request);
        assert!(matches!(over, Err((ref refusal, None)) if refusal == "refused"), "{over:?}");
        assert!(requested.lock().unwrap().is_empty(), "nothing is requested above the maximum");
        let within = ask_and_request(&crate::session::testing::FakeOwner::typing(&["60\nrestart app-api"]), &prompt, || "refused".to_string(), request);
        assert!(within.is_ok());
        assert_eq!(requested.lock().unwrap().as_slice(), [60]);
    }

    /// The Access tab, a host's route and the connections all request a grant at this pace: it is named once.
    #[test]
    fn a_requested_grant_is_read_back_every_two_seconds_for_up_to_a_minute() {
        assert_eq!((POLL_EVERY, ACTIVE_WITHIN), (Duration::from_secs(2), Duration::from_secs(60)));
    }

    #[test]
    fn the_default_grace_is_two_minutes_in_steps_of_ten_seconds() {
        let grace = Grace::default();
        assert_eq!((grace.span, grace.step), (Duration::from_secs(120), Duration::from_secs(10)));
    }

    #[test]
    fn a_pause_lasts_its_span_and_a_cancelled_connection_does_not_wait_it_out() {
        let cancel = CancelToken::default();
        let started = Instant::now();
        assert!(pause(&cancel, Duration::from_millis(30)));
        assert!(started.elapsed() >= Duration::from_millis(30));
        cancel.cancel();
        let started = Instant::now();
        assert!(!pause(&cancel, Duration::from_secs(30)));
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
