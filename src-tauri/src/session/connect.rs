//! Opening a session: the broker's connect loop around the engine. The engine fails fast where a person
//! must decide (an unknown or changed host key, a password wanted after a refused key); the broker asks — the window for host keys, the
//! session's owner for everything else — and connects again with what it learned. Every call here blocks: it runs on the session's own
//! thread (`lunport-session`, which the broker starts for each client; the client's connection thread only reads what the client sends,
//! so an answer can reach a question that waits here), never in async code and never on the UI thread.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use super::auth::{label, printable, prompt_wait, BrokerAuth, KeyStore, Owner, PasswordSource, PinPolicy, Reply};
use super::directory::{DirectoryError, GrantNeed, GrantReceipt, HostDirectory, Prepared};
use super::grants::{ask_and_request, pause, Declined, GateKey, Grace, GrantFailure, GrantGates};
use super::protocol::{kinds, AiAsker, GrantPrompt, HostQuery, QuestionKind};
use crate::ssh::{AuthMethod, ConnectError, HopRef, HostId, HostKey, Session, SshEngine, Target};
use crate::sync::env::Keychain;

/// How many passwords the person may type for one host in one connect (OpenSSH's `NumberOfPasswordPrompts`). The one that
/// `BrokerAuth::password` asks before it connects a host that starts with the password method is the first of them.
pub const PASSWORD_PROMPTS: usize = 3;

/// What one host can ask of a connect, in connects, when the person answers everything it asks: the pin that another connection made
/// meanwhile taken into the policy (once: the policy has a pin from then on), its host key confirmed (once, see
/// `Done::asked_host_key`), the key type on record that the server no longer has (a pin's or a saved key's, once:
/// `Done::unrestricted`) and its password typed `PASSWORD_PROMPTS` times. Each is followed by one more connect. The host key question and
/// the passwords each need one answer of the person; the pin taken meanwhile and the handshake without the key type on record need none.
const ROUNDS_PER_HOP: usize = 1 + 1 + 1 + PASSWORD_PROMPTS;

/// How many times a connect through `target` may go round: every host of the chain at the most it can ask (`ROUNDS_PER_HOP`), and the
/// connect that gets through. Everything that makes the loop go round again is capped for each host (`Done`, and the policy, which
/// takes a pin from the directory only while it has none), so no server reaches this, whatever it does, and neither does a person who
/// answers: it is a net under those caps, not a limit on what a chain may ask.
fn round_limit(target: &Target) -> usize {
    target.hops.len() * ROUNDS_PER_HOP + 1
}

/// The `kind` of a failure nobody is told about: the client went away.
pub const CANCELLED: &str = "cancelled";

/// Set when the session's owner went away (its connection ended): whatever the broker waits for (the window, a question) gives up, and
/// nothing more is connected.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// A saved key and when it was saved, for the question: the key a changed key differs from, or the saved key a key to confirm matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedSummary {
    pub fingerprint: String,
    pub pinned_at_ms: u64,
}

/// A host key for the person to confirm in Lunport's window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKeyQuestion {
    /// The saved host the key is for.
    pub host: HostId,
    pub user: String,
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint: String,
    /// `None` for a key Lunport has not seen; for a changed key, the one it differs from: the pin, or the key saved for the host that this
    /// device has not approved (another device saved it).
    pub changed: Option<PinnedSummary>,
    /// For a key this device has not approved that is the very key saved for the host (`HostDirectory::saved_for`): when it was saved.
    /// The person still decides; `None` for any other key.
    pub saved: Option<PinnedSummary>,
    /// The AI client whose request asks; `None` when a person's connection asks.
    pub ai: Option<AiAsker>,
}

/// Lunport's host key window, for the broker. It blocks until the person decides, the question times out or `cancel` is set, and returns
/// the fingerprint the person trusted (`None`: refused, closed, timed out, cancelled). The broker pins only the key it observed itself,
/// and only when the fingerprints match.
pub trait HostKeyConfirmer: Send + Sync {
    fn confirm(&self, question: &HostKeyQuestion, cancel: &CancelToken) -> Option<String>;

    /// `confirm`, telling a refusal from a question nobody answered (an AI client's call says which). A confirmer that
    /// cannot tell them apart calls every question it did not trust refused.
    fn decide(&self, question: &HostKeyQuestion, cancel: &CancelToken) -> HostKeyDecision {
        match self.confirm(question, cancel) {
            Some(fingerprint) => HostKeyDecision::Trusted(fingerprint),
            None => HostKeyDecision::Refused,
        }
    }
}

/// What the person did with a host key question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKeyDecision {
    /// They trusted the key with this fingerprint.
    Trusted(String),
    /// They refused it (Cancel, Refuse) or closed the window.
    Refused,
    /// Nobody answered before the question ran out of time or was withdrawn.
    Unanswered,
}

/// A session that is open, and the target it reached (with what the connect learned: the pins the person confirmed, and a hop that starts
/// with keyboard-interactive and went password first for a typed password).
pub struct Connected {
    pub session: Box<dyn Session>,
    pub target: Target,
}

/// Why no session was opened: the sentence for the user and the `kind` word of the error event (`protocol::kinds`). The text
/// is printable (`printable`): it is shown outside the shell's own data stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectFailure {
    pub kind: String,
    pub text: String,
}

impl ConnectFailure {
    /// Every failure is made here, so this is where its text goes through `printable`: some of it was written by a server (a protocol
    /// error, the algorithms a server offers) and some comes from the person's configuration or the client's request (aliases and user
    /// names), and none of it may reach a terminal with an escape sequence or a carriage return in it. The sentences themselves have no
    /// such character and come out as they are.
    fn new(kind: &str, text: impl Into<String>) -> ConnectFailure {
        ConnectFailure { kind: kind.to_string(), text: printable(&text.into()) }
    }

    fn cancelled() -> ConnectFailure {
        ConnectFailure::new(CANCELLED, "The connection was cancelled.")
    }
}

impl GrantFailure for ConnectFailure {
    fn sentence(&self) -> String {
        self.text.clone()
    }

    /// A connection that waited on another's grant request fails as a login that was refused.
    fn waited_on(sentence: String) -> ConnectFailure {
        ConnectFailure::new(kinds::AUTH, sentence)
    }
}

/// What the broker connects with.
pub struct Connector<'a> {
    pub engine: &'a dyn SshEngine,
    pub directory: &'a dyn HostDirectory,
    pub keys: &'a dyn KeyStore,
    pub keychain: &'a dyn Keychain,
    pub confirmer: &'a dyn HostKeyConfirmer,
    /// The app's gates on grant requests: connections that need the same grant ask once.
    pub grants: &'a GrantGates,
}

/// What the terminal reads while IAP is given time to see a grant.
const IAP_WAITING: &str = "IAP has not seen the grant yet; retrying for up to two minutes.";

/// `time` as a clock time of this computer's day, `HH:MM`, for the sentence that says until when a grant is active.
pub fn local_hhmm(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(time).format("%H:%M").to_string()
}

/// The hop an error is about; `None` for an error about the whole chain.
fn hop_of(error: &ConnectError) -> Option<&HopRef> {
    match error {
        ConnectError::BadJumpChain { .. } => None,
        ConnectError::Unreachable { hop, .. }
        | ConnectError::Tunnel { hop, .. }
        | ConnectError::Timeout { hop, .. }
        | ConnectError::HostKeyUnknown { hop, .. }
        | ConnectError::HostKeyMismatch { hop, .. }
        | ConnectError::NoCommonHostKeyAlgorithm { hop, .. }
        | ConnectError::AuthFailed { hop, .. }
        | ConnectError::AuthAbandoned { hop, .. }
        | ConnectError::Protocol { hop, .. } => Some(hop),
    }
}

/// The failure the user sees when the connect stops at `hop` (`None`: at the chain as a whole) for `reason`. A failure on a jump host
/// is said through it (`Could not connect through {jump alias}: {reason}`).
fn failure_at(hop: Option<&HopRef>, target: &Target, kind: &str, reason: impl fmt::Display) -> ConnectFailure {
    let destination = target.hops.last().map(|hop| &hop.id);
    match hop {
        Some(hop) if Some(&hop.id) != destination => ConnectFailure::new(kind, format!("Could not connect through {}: {reason}", hop.alias)),
        _ => ConnectFailure::new(kind, reason.to_string()),
    }
}

/// The failure the user sees for an engine error.
fn failure_of(error: &ConnectError, target: &Target) -> ConnectFailure {
    let kind = match error {
        ConnectError::HostKeyUnknown { .. } | ConnectError::HostKeyMismatch { .. } => kinds::HOST_KEY,
        ConnectError::AuthFailed { .. } | ConnectError::AuthAbandoned { .. } => kinds::AUTH,
        _ => kinds::CONNECT,
    };
    failure_at(hop_of(error), target, kind, error)
}

/// The login of `hop` was abandoned because the person did not give the password (they cancelled the question, let it run out, or
/// the client went away): the failure is said through the jump host when `hop` is one. `BrokerAuth` remembers that a prompt of a
/// hop ended unanswered but not how, so the reason is the same for all three.
fn password_abandoned(hop: &HopRef, target: &Target) -> ConnectFailure {
    failure_of(&ConnectError::AuthAbandoned { hop: hop.clone(), reason: "the password was not given".to_string() }, target)
}

/// Whether a grant given at `prepared.granted_at` is still within IAP's grace: young enough, and not tried again more often than the
/// grace allows (a backstop for a grant time ahead of this computer's clock).
fn within_grace(prepared: &Prepared, grace: Grace, retries: u32) -> bool {
    let Some(granted_at) = prepared.granted_at else { return false };
    let young = SystemTime::now().duration_since(granted_at).unwrap_or_default() < grace.span;
    let most = (grace.span.as_millis() / grace.step.as_millis().max(1)) as u32 + 1;
    young && retries < most
}

pub(super) fn directory_failure(error: DirectoryError) -> ConnectFailure {
    match error {
        // The host is fine; the account may not connect as it is saved (no PAM grant, OS Login disagrees): a login failure.
        DirectoryError::Denied(text) => ConnectFailure::new(kinds::AUTH, text),
        other => ConnectFailure::new(kinds::HOST, other.to_string()),
    }
}

/// What a connect has done for each host so far, for the things it does only so often. A pass of the loop that is not the last is one
/// of these, so together they bound it (`round_limit`).
#[derive(Default)]
struct Done {
    /// Hosts whose key the person has been asked about. Once is all a connect needs: after the key was trusted (or the changed one
    /// accepted) the server presents that key. A server that then presents another one is not asked about again.
    asked_host_key: HashSet<HostId>,
    /// Hosts connected once more without the key type on record, a pin's or a saved key's.
    unrestricted: HashSet<HostId>,
    /// The passwords the person has been asked for, by host (`PASSWORD_PROMPTS` at the most).
    passwords_typed: HashMap<HostId, usize>,
}

impl Connector<'_> {
    /// Opens a session to the saved host `query` names, asking `owner` (the person at the client's terminal) what the login needs and the
    /// window about host keys, until it is open, it fails, or `cancel` is set. Once `cancel` is set the connect is over, however it
    /// came out: the failure is `cancelled` (nobody is told about it, whatever was being asked or tried when the client went away), and
    /// a session that did open meanwhile is closed here, on the caller's thread, instead of being handed to a client that is gone.
    pub fn connect(&self, query: &HostQuery, owner: &dyn Owner, cancel: &CancelToken) -> Result<Connected, ConnectFailure> {
        let result = self.connect_within(query, owner, cancel, round_limit, Grace::default());
        if !cancel.is_cancelled() {
            return result;
        }
        if let Ok(connected) = result {
            connected.session.close();
        }
        Err(ConnectFailure::cancelled())
    }

    /// Gets, ahead of a connection to the saved host `query` names, the Privileged Access Manager grant its route needs: the host is
    /// resolved and its route checked as a connect does first, and when no grant is in flight the person is asked and the grant requested
    /// and waited for through the same gates, so that a connection that needs the same grant meanwhile asks nobody twice. A route that
    /// needs no grant, or whose grant is held, asks nothing. Nothing is connected. Like `connect` it blocks, for as long as the person
    /// takes to answer and then for the request: it runs on a plain thread or a blocking one, never in async code.
    pub fn request_route_grant(&self, query: &HostQuery, owner: &dyn Owner, cancel: &CancelToken) -> Result<(), ConnectFailure> {
        if cancel.is_cancelled() {
            return Err(ConnectFailure::cancelled());
        }
        let target = self.directory.resolve(query).map_err(directory_failure)?;
        self.prepare_granted(&target, owner, cancel).map(drop)
    }

    /// `connect` with the bound on the rounds given (`round_limit` is the one `connect` uses) and IAP's grace given (`Grace::default()`
    /// is the real one): the net and the grace are tested with smaller ones.
    fn connect_within(&self, query: &HostQuery, owner: &dyn Owner, cancel: &CancelToken, rounds: fn(&Target) -> usize, grace: Grace) -> Result<Connected, ConnectFailure> {
        if cancel.is_cancelled() {
            return Err(ConnectFailure::cancelled());
        }
        let mut target = self.directory.resolve(query).map_err(directory_failure)?;
        // What the outside world has to say before anything connects (a PAM grant, OS Login): the target is read, never changed.
        let prepared = self.prepare_granted(&target, owner, cancel)?;
        let auth = BrokerAuth::new(self.keys, self.keychain, owner, self.directory).with_cancel(cancel);
        auth.unlock(&target).map_err(|text| ConnectFailure::new(kinds::AUTH, text))?;
        let policy = PinPolicy::from_target(&target);
        self.ask_for_saved_key_types(&mut target);
        let mut done = Done::default();
        let mut rounds_left = rounds(&target);
        // IAP's grace: whether the terminal was told, and how many times the tunnel was tried again (a backstop on the clock).
        let mut iap_told = false;
        let mut iap_retries: u32 = 0;
        while rounds_left > 0 {
            if cancel.is_cancelled() {
                return Err(ConnectFailure::cancelled());
            }
            auth.prepare(&target);
            let error = match self.engine.connect(&target, &policy, &auth) {
                Ok(session) => return Ok(Connected { session, target }),
                Err(error) => error,
            };
            // IAP refused the tunnel (4033) right after the PAM grant check passed on a grant given moments ago: IAP can take about
            // 1½ minutes to see a grant, so the tunnel is tried again every few seconds while the grace lasts, and
            // the person is told once. Those tries are not rounds: nothing was asked or learned.
            if matches!(error, ConnectError::Tunnel { code: Some(4033), .. }) && prepared.recent_grant && within_grace(&prepared, grace, iap_retries) {
                if !iap_told {
                    owner.host_key_notice(IAP_WAITING);
                    iap_told = true;
                }
                if !pause(cancel, grace.step) {
                    return Err(ConnectFailure::cancelled());
                }
                iap_retries += 1;
                continue;
            }
            rounds_left -= 1;
            match error {
                // The person gave up the password of a hop (cancelled the question, let it run out, or their client went away). The engine
                // asked it before it connected (a hop that starts with the password method) and went on without it, to a host key that was
                // not known yet, or a pinned key type the server no longer has, or a login that ended for want of the password ("no login
                // method could be tried" when the server offers nothing else). The attempt is over: the window is not opened
                // for it and nothing is pinned or connected again; the sentence is the abandonment, and the person connects again.
                ConnectError::HostKeyUnknown { ref hop, .. }
                | ConnectError::HostKeyMismatch { ref hop, .. }
                | ConnectError::NoCommonHostKeyAlgorithm { ref hop, .. }
                | ConnectError::AuthFailed { ref hop, .. }
                    if auth.cancelled(&hop.id) =>
                {
                    return Err(password_abandoned(hop, &target));
                }
                ConnectError::HostKeyUnknown { hop, key } => self.confirm(&mut target, &policy, &mut done, owner, cancel, &hop, &key, None)?,
                ConnectError::HostKeyMismatch { hop, key, pinned } => self.confirm(&mut target, &policy, &mut done, owner, cancel, &hop, &key, Some(pinned))?,
                // The handshake offered only the type of the key on record (the pin, or the key saved for a hop this device has
                // not approved) and the server has none of it any more. Once more without the restriction: the policy still knows a pin, so a
                // key of another type comes back as a changed key, with its warning; one of a saved key is asked about as changed as well.
                ConnectError::NoCommonHostKeyAlgorithm { ref hop, .. }
                    if target.hops.iter().any(|candidate| candidate.id == hop.id && candidate.pinned.is_some()) && done.unrestricted.insert(hop.id.clone()) =>
                {
                    if let Some(restricted) = target.hops.iter_mut().find(|candidate| candidate.id == hop.id) {
                        restricted.pinned = None;
                    }
                }
                ConnectError::AuthFailed { ref hop, ref tried, password_wanted, .. } => {
                    // A password given and refused: a typed one is forgotten; a saved one stays saved, and what the person types is used instead.
                    let refused = tried.contains(&AuthMethod::Password) && auth.password_source(&hop.id).is_some();
                    // The first time a hop is counted, a password the person typed is already there when `BrokerAuth::password` asked for it
                    // before the connect (a hop that starts with the password method): that was their first of `PASSWORD_PROMPTS`.
                    let typed = done.passwords_typed.entry(hop.id.clone()).or_insert_with(|| usize::from(auth.password_source(&hop.id) == Some(PasswordSource::Typed)));
                    if !(password_wanted || refused) || *typed >= PASSWORD_PROMPTS {
                        return Err(failure_of(&error, &target));
                    }
                    auth.forget_typed(&hop.id);
                    let asks = format!("{}@{}'s password: ", label(&hop.user), label(&hop.alias));
                    let question = if refused { format!("That password didn't work. {asks}") } else { asks };
                    let Some(index) = target.hops.iter().position(|candidate| candidate.id == hop.id) else { return Err(failure_of(&error, &target)) };
                    let deadline = std::time::Instant::now().checked_add(prompt_wait(&target.hops[index]));
                    *typed += 1;
                    match owner.ask_at(hop, QuestionKind::Password, &question, false, deadline) {
                        Reply::Answer(password) => {
                            auth.set_typed(&hop.id, password);
                            // The hop is connected again as it is. A server that takes a key and then wants the password
                            // (`AuthenticationMethods publickey,password`) still gets the key first, which a password-first reconnect
                            // would drop, and `BrokerAuth::password` answers the typed password from memory at once, so nobody waits while
                            // the connection is open. Only a hop with no password method in its sequence (it starts with
                            // keyboard-interactive) can use the password just by going password first.
                            if !target.hops[index].auth_sequence().contains(&AuthMethod::Password) {
                                target.hops[index].auth = AuthMethod::Password;
                            }
                        }
                        Reply::Cancelled | Reply::TimedOut => return Err(password_abandoned(hop, &target)),
                        Reply::Gone => return Err(ConnectFailure::cancelled()),
                    }
                }
                // The grace is over (or the grant has no time of its own): the refusal says why, so the person waits instead of doubting
                // the grant.
                ConnectError::Tunnel { code: Some(4033), .. } if prepared.recent_grant => {
                    let mut failure = failure_of(&error, &target);
                    let sentence = failure.text.trim_end_matches('.').to_string();
                    failure.text = format!("{sentence}; the grant became active moments ago, and IAP can take about 1½ minutes to see it.");
                    return Err(failure);
                }
                other => return Err(failure_of(&other, &target)),
            }
        }
        let alias = target.hops.last().map(|hop| hop.alias.clone()).unwrap_or_default();
        Err(ConnectFailure::new(kinds::CONNECT, format!("Lunport gave up connecting to {alias} after too many attempts.")))
    }

    /// The handshake's choice of key type for each hop this device has no approved pin for: the type of the key the library saved for it
    /// (another device saved it, or this one before its approval lapsed), set as the hop's `pinned`, which the engine reads only to choose
    /// the host key algorithms. The policy was made from the approved pins before this and trusts nothing
    /// of it. A server that has the saved key presents it, and is asked about as that key even when it has a type the client prefers;
    /// one that has none of its type is connected once more without the restriction. A pin that cannot be read here chooses nothing:
    /// the question reads it again.
    fn ask_for_saved_key_types(&self, target: &mut Target) {
        for hop in target.hops.iter_mut().filter(|hop| hop.pinned.is_none()) {
            if let Ok(Some(saved)) = self.directory.saved_for(&hop.reference()) {
                hop.pinned = Some(saved.key);
            }
        }
    }

    /// `HostDirectory::prepare`, with the grant it may need obtained first: a connection a person
    /// drives asks them through `owner`, requests the grant and checks again; the check then passes, or its refusal stands.
    fn prepare_granted(&self, target: &Target, owner: &dyn Owner, cancel: &CancelToken) -> Result<Prepared, ConnectFailure> {
        let public_key = |key_id: &str| self.keys.key(key_id).map(|key| key.public_key);
        match self.directory.prepare(target, &public_key, cancel) {
            Ok(prepared) => Ok(prepared),
            Err(DirectoryError::GrantNeeded(need)) => {
                self.obtain_grant(&need, owner, cancel)?;
                if cancel.is_cancelled() {
                    return Err(ConnectFailure::cancelled());
                }
                // The grant is active now (requested here, or by the connection this one waited on): a second refusal is the answer.
                self.directory.prepare(target, &public_key, cancel).map_err(|error| directory_failure(error.for_automation()))
            }
            Err(error) => Err(directory_failure(error)),
        }
    }

    /// Gets the grant `need` describes: through the app's gate, so that connections needing the same grant at once ask the person once.
    /// The lead asks and requests; the others take the lead's outcome, and the person's no or no answer to the lead's question as their
    /// own.
    fn obtain_grant(&self, need: &GrantNeed, owner: &dyn Owner, cancel: &CancelToken) -> Result<(), ConnectFailure> {
        self.grants.obtain(GateKey::of(need), owner, cancel, &need.refusal_sentence(), || self.request_grant(need, owner, cancel))
    }

    /// Asks the person for a justification and a duration (Lunport's Request-a-grant window, five minutes), requests the grant and waits
    /// for it to become active, and tells the terminal what was got. Cancel, no answer in time, a client that went away or an answer that
    /// is not one end with the refusal that names the gcloud command, and with the person's no or no answer (`Declined`).
    fn request_grant(&self, need: &GrantNeed, owner: &dyn Owner, cancel: &CancelToken) -> Result<GrantReceipt, (ConnectFailure, Option<Declined>)> {
        let max_minutes = super::protocol::max_minutes_of(self.directory.grant_max_secs(need));
        let minutes = super::protocol::cap_minutes(need.duration_secs / 60, max_minutes);
        let prompt = GrantPrompt { project: need.project.clone(), entitlement: need.entitlement.clone(), minutes, justification: need.justification.clone(), max_minutes, suggested: None };
        ask_and_request(
            owner,
            &prompt,
            || ConnectFailure::new(kinds::AUTH, need.refusal_sentence()),
            |answer| self.directory.request_grant(need, &answer.justification, answer.minutes * 60, cancel).map_err(directory_failure),
        )
    }

    /// The pinned key `pinned`, which the key the server presented was compared with, as the question about a changed key shows it: its
    /// fingerprint, and when the directory pinned it. The date is the one of the directory's record of that very key. A directory that no
    /// longer holds it (another connection replaced or forgot the pin since this connect resolved the host) has no date to give, and a key
    /// that is not pinned any more cannot be replaced either (`replace_pin` refuses it, after the person has decided), so the connect
    /// ends here with a failure of kind `host` (said through the jump host when `hop` is one) and connecting again starts from the pin as
    /// it is now. The refusal is the safest answer: the question has no place for a missing date, and a date that is made up (1970) or
    /// belongs to another key is worse than none.
    fn pinned_summary(&self, target: &Target, hop: &HopRef, pinned: &HostKey) -> Result<PinnedSummary, ConnectFailure> {
        match self.directory.pinned_for(hop).map_err(|error| failure_at(Some(hop), target, kinds::HOST, error))? {
            Some(record) if record.key.fingerprint == pinned.fingerprint => Ok(PinnedSummary { fingerprint: pinned.fingerprint.clone(), pinned_at_ms: record.pinned_at_ms }),
            _ => {
                let sentence = format!("Lunport's record of {}'s host key changed while it was connecting. Connect again.", hop.alias);
                Err(failure_at(Some(hop), target, kinds::HOST, sentence))
            }
        }
    }

    /// Asks the window about `key`, which `hop` presented (`pinned`: the key on record, for a changed key). Without a pin this device
    /// approved, the key the library saved for the host decides what is asked (`HostDirectory::saved_for`): a different one makes `key` a
    /// changed key, the same one a key to confirm here that was saved before. When the person trusts exactly this key, it is pinned (or
    /// replaces the old pin) and the next round connects with it; anything else ends the connect.
    #[allow(clippy::too_many_arguments)]
    fn confirm(
        &self,
        target: &mut Target,
        policy: &PinPolicy,
        done: &mut Done,
        owner: &dyn Owner,
        cancel: &CancelToken,
        hop: &HopRef,
        key: &HostKey,
        pinned: Option<HostKey>,
    ) -> Result<(), ConnectFailure> {
        // The engine found a key that the policy has no pin for, and the directory holds one by now: another connection pinned a key since
        // this one resolved the host. The window would say that Lunport has not seen a key it has, and `pin` would turn the person's yes
        // down. The policy takes that pin and the next round decides: the server shows the pinned key (nothing to ask) or another one (a
        // changed key, with the pin and its date). From then on the policy has a pin for the host, so this happens once for each host.
        if pinned.is_none() {
            if let Some(record) = self.directory.pinned_for(hop).map_err(|error| failure_at(Some(hop), target, kinds::HOST, error))? {
                policy.pin(&hop.id, record.key.clone());
                // A hop already connected without the restriction (its server has none of the type it was asked for, the saved key's)
                // keeps going without it: asking for that type again would only fail the same way.
                if !done.unrestricted.contains(&hop.id) {
                    if let Some(refreshed) = target.hops.iter_mut().find(|candidate| candidate.id == hop.id) {
                        refreshed.pinned = Some(record.key);
                    }
                }
                return Ok(());
            }
        }
        // A host's key is asked about once in a connect. After the person trusted a key (or accepted the changed one) the server presents
        // that key; one that presents another still is a server whose key keeps changing, and asking again for each key it shows would
        // only teach clicking through. The sentence is about the server's key and blames nobody.
        if !done.asked_host_key.insert(hop.id.clone()) {
            let sentence = format!("The host key of {} kept changing while Lunport was connecting. Connection refused.", hop.alias);
            return Err(failure_at(Some(hop), target, kinds::HOST_KEY, sentence));
        }
        // The summary first: when there is none to give, nobody is asked, and nobody is told to wait for a window that stays closed.
        let (pinned, changed, saved) = match pinned {
            Some(pinned) => {
                let summary = self.pinned_summary(target, hop, &pinned)?;
                (Some(pinned), Some(summary), None)
            }
            // No pin this device approved, but the library may have one: another device saved it, or this one before its approval lapsed.
            // It is never trusted from here. A different key is asked about as the changed key it is,
            // with that pin and its date, and accepting it replaces that pin; the very key that was saved is asked about as new, saying
            // when it was saved.
            None => match self.directory.saved_for(hop).map_err(|error| failure_at(Some(hop), target, kinds::HOST, error))? {
                Some(record) => {
                    let summary = PinnedSummary { fingerprint: record.key.fingerprint.clone(), pinned_at_ms: record.pinned_at_ms };
                    if record.key == *key {
                        (None, None, Some(summary))
                    } else {
                        (Some(record.key), Some(summary), None)
                    }
                }
                None => (None, None, None),
            },
        };
        // The client may have gone away while the engine was connecting: nobody is left to be told that the window waits, or to wait for it.
        if cancel.is_cancelled() {
            return Err(ConnectFailure::cancelled());
        }
        owner.host_key_notice(&format!("Waiting for you to confirm {}'s host key in Lunport.", label(&hop.alias)));
        let question = HostKeyQuestion {
            ai: None,
            host: hop.id.clone(),
            user: hop.user.clone(),
            alias: hop.alias.clone(),
            hostname: hop.hostname.clone(),
            port: hop.port,
            algorithm: key.algorithm.clone(),
            fingerprint: key.fingerprint.clone(),
            changed,
            saved,
        };
        let trusted = self.confirmer.confirm(&question, cancel);
        if cancel.is_cancelled() {
            return Err(ConnectFailure::cancelled());
        }
        if trusted.as_deref() != Some(key.fingerprint.as_str()) {
            let refused = match pinned {
                None => ConnectError::HostKeyUnknown { hop: hop.clone(), key: key.clone() },
                Some(pinned) => ConnectError::HostKeyMismatch { hop: hop.clone(), key: key.clone(), pinned },
            };
            return Err(failure_of(&refused, target));
        }
        self.directory
            .pin_confirmed(hop, pinned.as_ref(), key, cancel, &|| Ok(()))
            .map_err(|error| failure_at(Some(hop), target, kinds::HOST_KEY, error))?;
        policy.pin(&hop.id, key.clone());
        if let Some(confirmed) = target.hops.iter_mut().find(|candidate| candidate.id == hop.id) {
            confirmed.pinned = Some(key.clone());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use super::*;
    use crate::session::auth::Reply;
    use crate::session::directory::{GrantNeed, GrantReceipt, PinnedKey, Prepared};
    use crate::session::grants::GrantGates;
    use crate::session::protocol::GrantPrompt;
    use std::collections::VecDeque;
    use std::sync::{Condvar, Mutex};
    use std::time::SystemTime;
    use crate::session::testing::{locked, Decision, FakeConfirmer, FakeDirectory, FakeKeys, FakeOwner, PINNED_AT_MS, TEST_PASSPHRASE};
    use crate::ssh::fake::{default_server_key, FakeEngine, FakeEvent, FakeLogin, FakeMethods};
    use crate::ssh::russh_engine::toy_server::{ToyBehavior, ToyLogin, ToyServer};
    use crate::ssh::russh_engine::{EngineOptions, RusshEngine};
    use crate::ssh::{AuthMethod, AuthSource, Hop, HostKey, HostKeyPolicy, HostKeyVerdict};
    use crate::sync::slot_rules::test_keys;
    use crate::sync::testkit::MemKeychain;

    const WAITING: &str = "Waiting for you to confirm web's host key in Lunport.";

    fn key(line: &str) -> HostKey {
        HostKey::from_openssh_line(line).unwrap()
    }

    fn web() -> HostQuery {
        HostQuery::Alias("web".into())
    }

    /// An engine that counts the connects it is asked for, the ones that fail too (`FakeEngine::events` only has the ones that got through).
    /// It dereferences to the engine it wraps.
    struct Counting<E> {
        inner: E,
        attempts: AtomicUsize,
    }

    impl<E> Counting<E> {
        fn new(inner: E) -> Counting<E> {
            Counting { inner, attempts: AtomicUsize::new(0) }
        }

        fn attempts(&self) -> usize {
            self.attempts.load(Ordering::SeqCst)
        }
    }

    impl<E> std::ops::Deref for Counting<E> {
        type Target = E;

        fn deref(&self) -> &E {
            &self.inner
        }
    }

    impl<E: SshEngine> SshEngine for Counting<E> {
        fn connect(&self, target: &Target, host_keys: &dyn HostKeyPolicy, auth: &dyn AuthSource) -> Result<Box<dyn Session>, ConnectError> {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            self.inner.connect(target, host_keys, auth)
        }
    }

    struct World {
        engine: Counting<FakeEngine>,
        directory: FakeDirectory,
        keys: FakeKeys,
        keychain: MemKeychain,
        confirmer: FakeConfirmer,
        owner: FakeOwner,
        cancel: CancelToken,
        grants: GrantGates,
    }

    fn world(engine: FakeEngine, directory: FakeDirectory) -> World {
        World {
            engine: Counting::new(engine),
            directory,
            keys: FakeKeys::new(),
            keychain: MemKeychain::default(),
            confirmer: FakeConfirmer::default(),
            owner: FakeOwner::default(),
            cancel: CancelToken::default(),
            grants: GrantGates::default(),
        }
    }

    impl World {
        fn deciding(mut self, decisions: Vec<Decision>) -> World {
            self.confirmer = FakeConfirmer::deciding(decisions);
            self
        }

        fn typing(mut self, answers: &[&str]) -> World {
            self.owner = FakeOwner::typing(answers);
            self
        }

        /// The password of `web` is saved in the keychain, so that nobody is asked for it (the owner who has nothing to say would end the
        /// connect at that question, which these tests are not about).
        fn with_saved_password(self) -> World {
            self.keychain.set("host:id-web", "saved").unwrap();
            self
        }

        fn connect(&self, query: &HostQuery) -> Result<Connected, ConnectFailure> {
            self.connect_as(query, &self.owner)
        }

        /// The same, with another person at the terminal than the scripted one.
        fn connect_as(&self, query: &HostQuery, owner: &dyn Owner) -> Result<Connected, ConnectFailure> {
            self.connect_through(&self.directory, query, owner)
        }

        /// The same, with another directory than the world's.
        fn connect_through(&self, directory: &dyn HostDirectory, query: &HostQuery, owner: &dyn Owner) -> Result<Connected, ConnectFailure> {
            let connector = Connector { engine: &self.engine, directory, keys: &self.keys, keychain: &self.keychain, confirmer: &self.confirmer, grants: &self.grants };
            connector.connect(query, owner, &self.cancel)
        }

        /// The same, with the IAP grace given instead of the real two minutes.
        fn connect_with_grace(&self, directory: &dyn HostDirectory, query: &HostQuery, owner: &dyn Owner, grace: Grace) -> Result<Connected, ConnectFailure> {
            let connector = Connector { engine: &self.engine, directory, keys: &self.keys, keychain: &self.keychain, confirmer: &self.confirmer, grants: &self.grants };
            connector.connect_within(query, owner, &self.cancel, round_limit, grace)
        }

        /// Asks for the grant the route of `query` needs ahead of a connection, with another directory than the world's.
        fn request_route_grant_through(&self, directory: &dyn HostDirectory, query: &HostQuery, owner: &dyn Owner) -> Result<(), ConnectFailure> {
            let connector = Connector { engine: &self.engine, directory, keys: &self.keys, keychain: &self.keychain, confirmer: &self.confirmer, grants: &self.grants };
            connector.request_route_grant(query, owner, &self.cancel)
        }

        fn connects(&self) -> usize {
            self.engine.events().iter().filter(|event| matches!(event, FakeEvent::Connect { .. })).count()
        }
    }

    fn failure(kind: &str, text: &str) -> ConnectFailure {
        ConnectFailure { kind: kind.to_string(), text: text.to_string() }
    }

    #[test]
    fn a_host_whose_key_is_pinned_connects_without_a_question() {
        let world = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", default_server_key()));
        world.keychain.set("host:id-web", "saved").unwrap();
        let connected = world.connect(&web()).expect("connects");
        assert!(connected.session.is_alive());
        assert_eq!(connected.target.hops[0].alias, "web");
        assert!(world.confirmer.asked().is_empty() && world.owner.asked().is_empty());
        assert!(locked(&world.owner.notices).is_empty());
    }

    /// The first connect fails on the unknown key; the window asks; the trusted key is pinned and the broker connects again, so
    /// the user sees "confirm, connected".
    #[test]
    fn an_unknown_host_key_is_confirmed_in_the_window_then_pinned_and_the_broker_connects_again() {
        let world = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password)).deciding(vec![Decision::Trust]);
        world.keychain.set("host:id-web", "saved").unwrap();
        world.connect(&web()).expect("connects after the key was trusted");
        assert_eq!(*locked(&world.owner.notices), [WAITING]);
        let asked = world.confirmer.asked();
        assert_eq!(asked.len(), 1);
        assert_eq!(
            asked[0],
            HostKeyQuestion {
                ai: None,
                host: HostId::from("id-web"),
                user: "deploy".into(),
                alias: "web".into(),
                hostname: "web.example.com".into(),
                port: 22,
                algorithm: "ssh-ed25519".into(),
                fingerprint: test_keys::PLAIN_FINGERPRINT.into(),
                changed: None,
                saved: None,
            }
        );
        assert_eq!(world.directory.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), Some(default_server_key()));
        assert_eq!(world.connects(), 1, "one connect got through, after the one that stopped at the key");
    }

    #[test]
    fn an_unknown_host_key_the_person_does_not_trust_ends_the_connect_and_pins_nothing() {
        let world = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password)).with_saved_password().deciding(vec![Decision::Refuse]);
        assert_eq!(world.connect(&web()).err(), Some(failure(kinds::HOST_KEY, "The host key of web has not been confirmed yet.")));
        assert!(world.directory.pins().is_empty());
    }

    /// The window answers for one fingerprint; only the key the broker itself observed is pinned, and only when the two match (as deploy's
    /// "trust this key" works): a stale answer pins nothing.
    #[test]
    fn an_answer_for_another_fingerprint_pins_nothing() {
        let world = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password)).with_saved_password().deciding(vec![Decision::TrustFingerprint("SHA256:stale".into())]);
        assert_eq!(world.connect(&web()).err(), Some(failure(kinds::HOST_KEY, "The host key of web has not been confirmed yet.")));
        assert!(world.directory.pins().is_empty());
    }

    #[test]
    fn a_changed_host_key_shows_the_pinned_one_and_replaces_it_only_when_accepted() {
        let old = key(test_keys::ENC_PUBLIC);
        let refusing = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", old.clone())).with_saved_password().deciding(vec![Decision::Refuse]);
        assert_eq!(refusing.connect(&web()).err(), Some(failure(kinds::HOST_KEY, "The host key of web changed. Connection refused.")));
        assert_eq!(refusing.directory.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), Some(old.clone()), "the old pin stays");
        let asked = refusing.confirmer.asked();
        assert_eq!(asked[0].changed, Some(PinnedSummary { fingerprint: test_keys::ENC_FINGERPRINT.into(), pinned_at_ms: PINNED_AT_MS }));
        assert_eq!(asked[0].fingerprint, test_keys::PLAIN_FINGERPRINT);

        let accepting = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", old)).deciding(vec![Decision::Trust]);
        accepting.keychain.set("host:id-web", "saved").unwrap();
        accepting.connect(&web()).expect("connects with the accepted key");
        assert_eq!(accepting.directory.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), Some(default_server_key()));
        assert_eq!(*locked(&accepting.owner.notices), [WAITING]);
    }

    /// A key that differs from the one saved for the host, which this device has not approved (another
    /// device saved it), is a changed key. The window warns with the saved key and its date, and only accepting the new key replaces that
    /// pin; refused, the saved key stays as it was and this device has approved nothing.
    #[test]
    fn a_key_that_differs_from_a_saved_pin_this_device_has_not_approved_is_asked_about_as_changed() {
        let saved = key(test_keys::ENC_PUBLIC);
        let id = HostId::from("id-web");
        let directory = || FakeDirectory::new().with_host("web", AuthMethod::Password).with_saved_pin("web", saved.clone());
        let refusing = world(FakeEngine::new(), directory()).with_saved_password().deciding(vec![Decision::Refuse]);
        assert_eq!(refusing.connect(&web()).err(), Some(failure(kinds::HOST_KEY, "The host key of web changed. Connection refused.")));
        let asked = refusing.confirmer.asked();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].changed, Some(PinnedSummary { fingerprint: test_keys::ENC_FINGERPRINT.into(), pinned_at_ms: PINNED_AT_MS }));
        assert_eq!(asked[0].saved, None);
        assert_eq!(refusing.directory.pins().get(&id).map(|pin| pin.key.clone()), Some(saved.clone()), "the saved key stays");
        assert!(!refusing.directory.approved(&id));

        let accepting = world(FakeEngine::new(), directory()).with_saved_password().deciding(vec![Decision::Trust]);
        accepting.connect(&web()).expect("connects with the accepted key");
        let asked = accepting.confirmer.asked();
        assert_eq!(asked[0].changed.as_ref().map(|pinned| pinned.fingerprint.as_str()), Some(test_keys::ENC_FINGERPRINT));
        assert_eq!(accepting.directory.pins().get(&id).map(|pin| pin.key.clone()), Some(default_server_key()), "the new key replaced the saved one");
        assert!(accepting.directory.approved(&id));
    }

    /// The very key saved for the host, which this device has not approved yet, is confirmed here once, and the question says when it was
    /// saved: local trust is never taken from a saved pin, and trusting the key approves that pin as it is.
    #[test]
    fn the_very_key_saved_for_the_host_is_confirmed_here_once_and_the_question_says_when_it_was_saved() {
        let id = HostId::from("id-web");
        let world = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password).with_saved_pin("web", default_server_key()))
            .with_saved_password()
            .deciding(vec![Decision::Trust]);
        world.connect(&web()).expect("connects once the key is trusted here");
        world.connect(&web()).expect("and again without a question");
        let asked = world.confirmer.asked();
        assert_eq!(asked.len(), 1, "{asked:?}");
        assert_eq!(asked[0].changed, None, "not a changed key");
        assert_eq!(asked[0].saved, Some(PinnedSummary { fingerprint: test_keys::PLAIN_FINGERPRINT.into(), pinned_at_ms: PINNED_AT_MS }));
        assert!(world.directory.approved(&id));
    }

    /// The handshake asks for the type of the key saved for a host this device has not approved, as it does for a pin, without trusting
    /// it: a server that has the saved key next to a type the client prefers presents the saved key, and
    /// the question says it was saved, instead of warning about the server's other key.
    #[test]
    fn a_server_that_still_has_the_saved_key_presents_it_and_is_not_asked_about_as_changed() {
        let ecdsa = key(test_keys::ECDSA_PUBLIC);
        let world = world(
            FakeEngine::new().with_other_host_key_for("web", ecdsa.clone()),
            FakeDirectory::new().with_host("web", AuthMethod::Password).with_saved_pin("web", ecdsa.clone()),
        )
        .with_saved_password()
        .deciding(vec![Decision::Trust]);
        let connected = world.connect(&web()).expect("connects once the saved key is trusted here");
        let asked = world.confirmer.asked();
        assert_eq!(asked.len(), 1, "{asked:?}");
        assert_eq!((asked[0].fingerprint.as_str(), asked[0].changed.clone()), (test_keys::ECDSA_FINGERPRINT, None));
        assert_eq!(asked[0].saved.as_ref().map(|saved| saved.fingerprint.as_str()), Some(test_keys::ECDSA_FINGERPRINT));
        assert_eq!(connected.target.hops[0].pinned, Some(ecdsa.clone()));
        assert_eq!(world.directory.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), Some(ecdsa), "the saved pin stays");
        assert!(world.directory.approved(&HostId::from("id-web")));
    }

    /// A server that no longer has the saved key's type has nothing in common with that handshake: it is connected once more without the
    /// restriction, and its key is asked about as a changed key, with the saved one.
    #[test]
    fn a_server_without_the_saved_keys_type_is_asked_about_as_changed_after_one_unrestricted_handshake() {
        let ecdsa = key(test_keys::ECDSA_PUBLIC);
        let world = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password).with_saved_pin("web", ecdsa))
            .with_saved_password()
            .deciding(vec![Decision::Refuse]);
        assert_eq!(world.connect(&web()).err(), Some(failure(kinds::HOST_KEY, "The host key of web changed. Connection refused.")));
        let asked = world.confirmer.asked();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].changed.as_ref().map(|pinned| pinned.fingerprint.as_str()), Some(test_keys::ECDSA_FINGERPRINT));
        assert_eq!(world.engine.attempts(), 2, "the handshake for the saved type, then the one without the restriction");
    }

    /// A jump host's saved key is handled as the destination's: a different key is refused as a changed key, said through the jump host,
    /// and its saved key stays as it was.
    #[test]
    fn a_jump_hosts_key_that_differs_from_its_saved_pin_is_refused_as_changed_through_it() {
        let saved = key(test_keys::ENC_PUBLIC);
        let directory = FakeDirectory::new()
            .with_host("bastion", AuthMethod::Password)
            .with_host_via("db", AuthMethod::Password, &["bastion"])
            .with_saved_pin("bastion", saved.clone());
        let world = world(FakeEngine::new(), directory).deciding(vec![Decision::Refuse]);
        world.keychain.set("host:id-bastion", "saved").unwrap();
        world.keychain.set("host:id-db", "saved").unwrap();
        let refused = world.connect(&HostQuery::Alias("db".into())).err();
        assert_eq!(refused, Some(failure(kinds::HOST_KEY, "Could not connect through bastion: The host key of bastion changed. Connection refused.")));
        let asked = world.confirmer.asked();
        assert_eq!((asked.len(), asked[0].alias.as_str()), (1, "bastion"));
        assert_eq!(asked[0].changed.as_ref().map(|pinned| pinned.fingerprint.as_str()), Some(test_keys::ENC_FINGERPRINT));
        assert_eq!(world.directory.pins().get(&HostId::from("id-bastion")).map(|pin| pin.key.clone()), Some(saved));
        assert!(!world.directory.approved(&HostId::from("id-bastion")));
    }

    /// A directory whose record of the pin is another one by the time the broker looks it up for the question: another connection
    /// replaced or forgot the pin after this one resolved the host. `now` is what `pinned` answers from then on.
    struct PinMovedOn {
        inner: FakeDirectory,
        now: Option<PinnedKey>,
    }

    impl HostDirectory for PinMovedOn {
        fn resolve(&self, query: &HostQuery) -> Result<Target, DirectoryError> {
            self.inner.resolve(query)
        }

        fn pinned(&self, _host: &HostId) -> Result<Option<PinnedKey>, DirectoryError> {
            Ok(self.now.clone())
        }

        fn pin(&self, host: &HostId, key: &HostKey) -> Result<(), DirectoryError> {
            self.inner.pin(host, key)
        }

        fn replace_pin(&self, host: &HostId, previous: &HostKey, key: &HostKey) -> Result<(), DirectoryError> {
            self.inner.replace_pin(host, previous, key)
        }

        fn password_account(&self, host: &HostId) -> String {
            self.inner.password_account(host)
        }
    }

    /// The question about a changed key names the key that is pinned and when it was pinned, and the date belongs to that key. When the
    /// directory does not hold the key the server's was compared with any more (another connection replaced or forgot the pin since this
    /// one resolved the host), there is no date to show: not 1970, and not the date of some other key. Nor is it worth asking: replacing a
    /// key that is not pinned is refused, after the person has decided. The connect ends and says so; connecting again starts from the
    /// pin as it is now, with nothing to ask when another connection accepted the new key.
    #[test]
    fn a_changed_host_key_is_not_asked_about_when_the_directory_no_longer_has_the_pin_it_was_compared_with() {
        let old = key(test_keys::ENC_PUBLIC);
        let saved = || FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", old.clone());
        let forgotten = PinMovedOn { inner: saved(), now: None };
        let replaced = PinMovedOn { inner: saved(), now: Some(PinnedKey { key: key(test_keys::ECDSA_PUBLIC), pinned_at_ms: 42 }) };
        let sentence = "Lunport's record of web's host key changed while it was connecting. Connect again.";
        for (what, directory) in [("forgotten", forgotten), ("replaced", replaced)] {
            let world = world(FakeEngine::new(), FakeDirectory::new()).with_saved_password().deciding(vec![Decision::Trust]);
            assert_eq!(world.connect_through(&directory, &web(), &world.owner).err(), Some(failure(kinds::HOST, sentence)), "{what}");
            assert!(world.confirmer.asked().is_empty(), "{what}: the window was not asked");
            assert!(locked(&world.owner.notices).is_empty(), "{what}: nobody was told to wait for it either");
            assert_eq!(directory.inner.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), Some(old.clone()), "{what}: nothing was pinned over the old key");
        }
    }

    /// A directory in which another connection has pinned a key since this one resolved the host: `resolve` still answers with no pin in
    /// the hops, while `pinned`, `pin` and `replace_pin` see the pin of the directory it wraps.
    struct ResolvedBeforeThePin(FakeDirectory);

    impl HostDirectory for ResolvedBeforeThePin {
        fn resolve(&self, query: &HostQuery) -> Result<Target, DirectoryError> {
            let mut target = self.0.resolve(query)?;
            target.hops.iter_mut().for_each(|hop| hop.pinned = None);
            Ok(target)
        }

        fn pinned(&self, host: &HostId) -> Result<Option<PinnedKey>, DirectoryError> {
            self.0.pinned(host)
        }

        fn pin(&self, host: &HostId, key: &HostKey) -> Result<(), DirectoryError> {
            self.0.pin(host, key)
        }

        fn replace_pin(&self, host: &HostId, previous: &HostKey, key: &HostKey) -> Result<(), DirectoryError> {
            self.0.replace_pin(host, previous, key)
        }

        fn password_account(&self, host: &HostId) -> String {
            self.0.password_account(host)
        }
    }

    /// The engine finds a key it has no pin for, but the directory has one by now (another connection pinned it while this one was
    /// connecting). The window must not say that Lunport has not seen the key before: the broker connects again with that pin in the
    /// policy. If the server shows the pinned key, nothing is asked; if it shows another one, the person is asked about a changed key,
    /// with the pin and its date, and accepting it replaces that pin (a pin of the unknown-key question would be refused).
    #[test]
    fn a_pin_made_meanwhile_by_another_connection_is_used_and_not_asked_about_as_a_key_never_seen() {
        let pinned_since = |pin: HostKey| ResolvedBeforeThePin(FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", pin));
        let same = pinned_since(default_server_key());
        let world_same = world(FakeEngine::new(), FakeDirectory::new()).with_saved_password().deciding(vec![Decision::Trust]);
        let connected = world_same.connect_through(&same, &web(), &world_same.owner).expect("the pinned key is the server's");
        assert!(world_same.confirmer.asked().is_empty() && locked(&world_same.owner.notices).is_empty(), "nothing to ask: the server shows the pinned key");
        assert_eq!((world_same.engine.attempts(), connected.target.hops[0].pinned.clone()), (2, Some(default_server_key())));

        let other = pinned_since(key(test_keys::ENC_PUBLIC));
        let world_other = world(FakeEngine::new(), FakeDirectory::new()).with_saved_password().deciding(vec![Decision::Trust]);
        world_other.connect_through(&other, &web(), &world_other.owner).expect("the changed key is accepted");
        let asked = world_other.confirmer.asked();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].changed, Some(PinnedSummary { fingerprint: test_keys::ENC_FINGERPRINT.into(), pinned_at_ms: PINNED_AT_MS }), "a changed key, not a key never seen");
        assert_eq!(other.0.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), Some(default_server_key()), "the pin was replaced");
        assert_eq!(world_other.engine.attempts(), 3, "the connect that found the key, the one that found it changed, the one that got in");
    }

    /// A directory that cannot write a pin (`pin` and `replace_pin` fail with `reason`) and answers everything else as the one it wraps.
    struct PinsCannotBeWritten {
        inner: FakeDirectory,
        reason: &'static str,
    }

    impl HostDirectory for PinsCannotBeWritten {
        fn resolve(&self, query: &HostQuery) -> Result<Target, DirectoryError> {
            self.inner.resolve(query)
        }

        fn pinned(&self, host: &HostId) -> Result<Option<PinnedKey>, DirectoryError> {
            self.inner.pinned(host)
        }

        fn pin(&self, _host: &HostId, _key: &HostKey) -> Result<(), DirectoryError> {
            Err(DirectoryError::Failed(self.reason.to_string()))
        }

        fn replace_pin(&self, _host: &HostId, _previous: &HostKey, _key: &HostKey) -> Result<(), DirectoryError> {
            Err(DirectoryError::Failed(self.reason.to_string()))
        }

        fn password_account(&self, host: &HostId) -> String {
            self.inner.password_account(host)
        }
    }

    /// A directory whose pins could be read when the host was resolved, and cannot be any more (the file was damaged meanwhile): `resolve`
    /// reads `resolved`, every call that reads or writes the pins goes to `store`, whose pins cannot be read.
    struct PinsCannotBeRead {
        resolved: FakeDirectory,
        store: FakeDirectory,
    }

    impl HostDirectory for PinsCannotBeRead {
        fn resolve(&self, query: &HostQuery) -> Result<Target, DirectoryError> {
            self.resolved.resolve(query)
        }

        fn pinned(&self, host: &HostId) -> Result<Option<PinnedKey>, DirectoryError> {
            self.store.pinned(host)
        }

        fn pin(&self, host: &HostId, key: &HostKey) -> Result<(), DirectoryError> {
            self.store.pin(host, key)
        }

        fn replace_pin(&self, host: &HostId, previous: &HostKey, key: &HostKey) -> Result<(), DirectoryError> {
            self.store.replace_pin(host, previous, key)
        }

        fn password_account(&self, host: &HostId) -> String {
            self.resolved.password_account(host)
        }
    }

    /// A failure on a jump host is said through it, and so is every way a jump host's key can end the connect: the person does not
    /// trust it, trusts it and the pin cannot be written, the directory's record of the pin moved on meanwhile, or the pins cannot be read.
    #[test]
    fn a_host_key_problem_of_a_jump_host_is_said_through_it() {
        let key_hop = || AuthMethod::Key { key_id: "k-plain".into() };
        let chain = || FakeDirectory::new().with_host("bastion", key_hop()).with_host_via("db", key_hop(), &["bastion"]);
        let db = HostQuery::Alias("db".into());
        let through = |kind: &str, text: &str| Some(failure(kind, &format!("Could not connect through bastion: {text}")));

        let unknown = world(FakeEngine::new(), chain()).deciding(vec![Decision::Refuse]);
        assert_eq!(unknown.connect(&db).err(), through(kinds::HOST_KEY, "The host key of bastion has not been confirmed yet."));

        let changed = world(FakeEngine::new(), chain().with_pin("bastion", key(test_keys::ENC_PUBLIC))).deciding(vec![Decision::Refuse]);
        assert_eq!(changed.connect(&db).err(), through(kinds::HOST_KEY, "The host key of bastion changed. Connection refused."));

        let unwritable = PinsCannotBeWritten { inner: chain(), reason: "Lunport cannot write its pinned host keys in host-pins.json." };
        let trusting = world(FakeEngine::new(), FakeDirectory::new()).deciding(vec![Decision::Trust]);
        assert_eq!(
            trusting.connect_through(&unwritable, &db, &trusting.owner).err(),
            through(kinds::HOST_KEY, "Lunport cannot write its pinned host keys in host-pins.json.")
        );

        let forgotten = PinMovedOn { inner: chain().with_pin("bastion", key(test_keys::ENC_PUBLIC)), now: None };
        let trusting = world(FakeEngine::new(), FakeDirectory::new()).deciding(vec![Decision::Trust]);
        assert_eq!(
            trusting.connect_through(&forgotten, &db, &trusting.owner).err(),
            through(kinds::HOST, "Lunport's record of bastion's host key changed while it was connecting. Connect again.")
        );
        assert!(trusting.confirmer.asked().is_empty());

        // The pins cannot be read when the key is to be asked about: for a key the policy has no pin for, and for a changed one.
        for (what, resolved) in [("unknown", chain()), ("changed", chain().with_pin("bastion", key(test_keys::ENC_PUBLIC)))] {
            let unreadable = PinsCannotBeRead { resolved, store: FakeDirectory::new().with_unreadable_pins() };
            let trusting = world(FakeEngine::new(), FakeDirectory::new()).deciding(vec![Decision::Trust]);
            assert_eq!(
                trusting.connect_through(&unreadable, &db, &trusting.owner).err(),
                through(kinds::HOST, "Lunport cannot read its pinned host keys in host-pins.json (the file is damaged)."),
                "{what}"
            );
            assert!(trusting.confirmer.asked().is_empty(), "{what}");
        }
    }

    /// A pinned host whose server no longer has a key of the pinned type would fail with "no common algorithm", because the
    /// handshake offers only the pinned type. The broker connects once more without that restriction, so the person gets the normal
    /// changed-key warning instead.
    #[test]
    fn a_pinned_host_that_now_has_another_key_type_gets_the_changed_key_warning_not_an_algorithm_error() {
        let ecdsa = key(test_keys::ECDSA_PUBLIC);
        let world = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", ecdsa.clone())).deciding(vec![Decision::Trust]);
        world.keychain.set("host:id-web", "saved").unwrap();
        let connected = world.connect(&web()).expect("connects once the new key was accepted");
        let asked = world.confirmer.asked();
        assert_eq!((asked.len(), asked[0].algorithm.as_str()), (1, "ssh-ed25519"));
        assert_eq!(asked[0].changed.as_ref().map(|pinned| pinned.fingerprint.as_str()), Some(test_keys::ECDSA_FINGERPRINT));
        assert_eq!(world.directory.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), Some(default_server_key()));
        assert_eq!(connected.target.hops[0].pinned, Some(default_server_key()), "the reconnect offered the new key's type");

        let refusing = world_refusing_algorithm_change(ecdsa);
        assert_eq!(refusing.connect(&web()).err(), Some(failure(kinds::HOST_KEY, "The host key of web changed. Connection refused.")));
    }

    /// The broker connects again without the pinned key type once for a host: when the server still has nothing in common with the
    /// offer, the error stands. A host with no pin has no restriction to lift and is not tried again at all.
    #[test]
    fn the_connect_without_the_pinned_key_type_is_tried_once_for_a_host_and_only_for_a_pinned_one() {
        let saved = || FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-plain".into() });
        let none_in_common = |directory: &FakeDirectory| {
            let web = directory.resolve(&web()).unwrap().hops.remove(0).reference();
            FakeEngine::new().failing_with(ConnectError::NoCommonHostKeyAlgorithm { hop: web, ours: vec!["ssh-ed25519".into()], theirs: vec!["ssh-dss".into()] })
        };
        let sentence = failure(kinds::CONNECT, "Could not agree on a host key algorithm with web: the server offers ssh-dss, Lunport accepts ssh-ed25519.");

        let pinned = saved().with_pin("web", default_server_key());
        let pinned = world(none_in_common(&pinned), pinned);
        assert_eq!(pinned.connect(&web()).err(), Some(sentence.clone()));
        assert_eq!(pinned.engine.attempts(), 2, "once more without the restriction, and no more");

        let unpinned = saved();
        let unpinned = world(none_in_common(&unpinned), unpinned);
        assert_eq!(unpinned.connect(&web()).err(), Some(sentence));
        assert_eq!(unpinned.engine.attempts(), 1, "nothing was restricted, so there is nothing to try again without");
    }

    fn world_refusing_algorithm_change(pinned: HostKey) -> World {
        world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", pinned)).with_saved_password().deciding(vec![Decision::Refuse])
    }

    /// The fallback password after a refused key is not typed while the connection waits (russh spins then): the engine reports that a
    /// password is wanted, the broker asks, and connects again with the hop as it is: the key stays first, as OpenSSH does
    /// it, and the engine gets the typed password from memory. The fake engine does not model a server that takes the key and then wants
    /// the password, so it cannot tell this order from the password first in a login; the tests on the in-process server below can.
    #[test]
    fn a_password_wanted_after_a_refused_key_is_asked_for_and_the_broker_connects_again_with_the_hops_own_method_order() {
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let directory = FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-plain".into() }).with_pin("web", default_server_key());
        let world = world(engine, directory).typing(&["right"]);
        let connected = world.connect(&web()).expect("the typed password gets in");
        assert_eq!(world.owner.questions(), ["deploy@web's password: "]);
        assert_eq!(connected.target.hops[0].auth, AuthMethod::Key { key_id: "k-plain".into() }, "the hop keeps its own method order");
    }

    /// A hop with no password method in its sequence (it starts with keyboard-interactive) can use a typed password only when it goes
    /// password first: it is the one hop whose method changes.
    #[test]
    fn a_keyboard_interactive_only_hop_is_connected_again_with_the_password_first() {
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let directory = FakeDirectory::new().with_host("web", AuthMethod::Interactive).with_pin("web", default_server_key());
        let world = world(engine, directory).typing(&["right"]);
        let connected = world.connect(&web()).expect("the typed password gets in");
        assert_eq!(world.owner.questions(), ["deploy@web's password: "]);
        assert_eq!(connected.target.hops[0].auth, AuthMethod::Password);
    }

    #[test]
    fn a_refused_password_is_asked_for_again_up_to_three_times() {
        let engine = || FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let directory = || FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-plain".into() }).with_pin("web", default_server_key());
        let third_time = world(engine(), directory()).typing(&["one", "two", "right"]);
        third_time.connect(&web()).expect("the third password is right");
        let again = "That password didn't work. deploy@web's password: ";
        assert_eq!(third_time.owner.questions(), ["deploy@web's password: ", again, again]);

        let never = world(engine(), directory()).typing(&["one", "two", "three", "right"]);
        assert_eq!(never.connect(&web()).err(), Some(failure(kinds::AUTH, "Authentication failed for deploy@web (tried: publickey, password).")));
        assert_eq!(never.owner.asked().len(), PASSWORD_PROMPTS);
    }

    /// The password a hop that starts with the password method is asked for before it connects (`BrokerAuth::password`) is the first
    /// password the person types for that hop, and the limit of three counts it: with nothing saved and every answer wrong, the person is
    /// asked three times, not four. A saved password that is refused is not one the person typed, so it is not counted.
    #[test]
    fn a_password_first_host_asks_for_its_password_three_times_at_most_the_one_before_the_connect_included() {
        let engine = || FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let directory = || FakeDirectory::new().with_host("web", AuthMethod::Password);
        let wrong = ["one", "two", "three", "four", "five"];
        let failed = failure(kinds::AUTH, "Authentication failed for deploy@web (tried: password).");
        let again = "That password didn't work. deploy@web's password: ";

        let never = world(engine(), directory().with_pin("web", default_server_key())).typing(&wrong);
        assert_eq!(never.connect(&web()).err(), Some(failed.clone()));
        assert_eq!(never.owner.questions(), ["deploy@web's password: ", again, again]);

        let first_contact = world(engine(), directory()).deciding(vec![Decision::Trust]).typing(&wrong);
        assert_eq!(first_contact.connect(&web()).err(), Some(failed.clone()));
        assert_eq!(first_contact.owner.questions(), ["deploy@web's password: ", again, again], "the host key window in between changes nothing");

        let saved = world(engine(), directory().with_pin("web", default_server_key())).typing(&wrong);
        saved.keychain.set("host:id-web", "old").unwrap();
        assert_eq!(saved.connect(&web()).err(), Some(failed));
        assert_eq!(saved.owner.questions(), [again; PASSWORD_PROMPTS], "the saved password was not typed by the person: three questions are theirs");

        let third_time = world(engine(), directory().with_pin("web", default_server_key())).typing(&["one", "two", "right"]);
        third_time.connect(&web()).expect("the third password is right");
        assert_eq!(third_time.owner.asked().len(), PASSWORD_PROMPTS);
    }

    /// A saved password that the server refuses: the person is asked, and what they type is used instead of the saved one.
    #[test]
    fn a_saved_password_that_is_refused_is_asked_for() {
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("new")));
        let world = world(engine, FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", default_server_key())).typing(&["new"]);
        world.keychain.set("host:id-web", "old").unwrap();
        world.connect(&web()).expect("the typed password gets in");
        assert_eq!(world.owner.questions(), ["That password didn't work. deploy@web's password: "]);
        assert_eq!(world.keychain.entry("host:id-web").as_deref(), Some("old"), "the saved password is not changed");
    }

    #[test]
    fn a_cancelled_password_question_abandons_the_connect() {
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let mut world = world(engine, FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-plain".into() }).with_pin("web", default_server_key()));
        world.owner = FakeOwner::answering(vec![Reply::Cancelled]);
        assert_eq!(world.connect(&web()).err(), Some(failure(kinds::AUTH, "Authentication for web was abandoned (the password was not given).")));
    }

    /// The password a hop that starts with the password method is asked for before it connects was cancelled, let run out, or its client
    /// went away, and the server offers nothing else: the engine ends the login with "no login method could be tried". The person did not
    /// fail to log in, they declined to, so it reads as the abandonment it is, and they are not asked again.
    #[test]
    fn a_password_prompt_that_ended_unanswered_reads_as_abandoned_and_not_as_a_failed_login() {
        for reply in [Reply::Cancelled, Reply::TimedOut, Reply::Gone] {
            let label = format!("{reply:?}");
            let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
            let mut world = world(engine, FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", default_server_key()));
            world.owner = FakeOwner::answering(vec![reply]);
            let abandoned = failure(kinds::AUTH, "Authentication for web was abandoned (the password was not given).");
            assert_eq!(world.connect(&web()).err(), Some(abandoned), "{label}");
            assert_eq!(world.owner.asked().len(), 1, "{label}: not asked again");
        }
    }

    /// The person cancels the password question of a first contact with a password-first host, lets it run out, or their client goes away.
    /// The engine asks it before it connects and goes on to the host key, which it has not seen yet, and the connect ends right there as
    /// abandoned (a cancelled or overdue prompt ends the attempt, and the person connects again). The window is not opened
    /// for a connect the person gave up, nobody is told to wait for it, nothing is pinned or replaced, and nothing connects again.
    #[test]
    fn a_cancelled_password_question_ends_the_connect_before_any_host_key_is_asked_about() {
        let abandoned = failure(kinds::AUTH, "Authentication for web was abandoned (the password was not given).");
        let cases = [
            ("a key not seen before", None),
            ("a changed key", Some(key(test_keys::ENC_PUBLIC))),
            ("a pinned key of another type", Some(key(test_keys::ECDSA_PUBLIC))),
        ];
        for (what, pin) in cases {
            for reply in [Reply::Cancelled, Reply::TimedOut, Reply::Gone] {
                let label = format!("{what}, {reply:?}");
                let directory = FakeDirectory::new().with_host("web", AuthMethod::Password);
                let directory = match &pin {
                    Some(pin) => directory.with_pin("web", pin.clone()),
                    None => directory,
                };
                let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
                let mut world = world(engine, directory).deciding(vec![Decision::Trust]);
                world.owner = FakeOwner::answering(vec![reply]);
                assert_eq!(world.connect(&web()).err(), Some(abandoned.clone()), "{label}");
                assert_eq!(world.owner.asked().len(), 1, "{label}: the password was asked for once");
                assert!(world.confirmer.asked().is_empty(), "{label}: the window was not asked");
                assert!(locked(&world.owner.notices).is_empty(), "{label}: nobody was told to wait for it");
                assert_eq!(world.directory.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), pin, "{label}: nothing was pinned or replaced");
                assert_eq!(world.engine.attempts(), 1, "{label}: no reconnect (without the pinned type, or at all) for a connect the person gave up");
            }
        }
    }

    /// The same for a jump host that starts with the password method: the connect ends there, said through it.
    #[test]
    fn a_cancelled_password_question_of_a_jump_host_ends_the_connect_before_its_host_key_is_asked_about() {
        let directory = FakeDirectory::new().with_host("bastion", AuthMethod::Password).with_host_via("db", AuthMethod::Password, &["bastion"]);
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let mut world = world(engine, directory).deciding(vec![Decision::Trust; 2]);
        world.owner = FakeOwner::answering(vec![Reply::Cancelled]);
        let through_bastion = "Could not connect through bastion: Authentication for bastion was abandoned (the password was not given).";
        assert_eq!(world.connect(&HostQuery::Alias("db".into())).err(), Some(failure(kinds::AUTH, through_bastion)));
        assert!(world.confirmer.asked().is_empty() && locked(&world.owner.notices).is_empty() && world.directory.pins().is_empty());
    }

    /// The engine's own abandonment keeps its own reason: when the host key is known and the server also offers keyboard-interactive, the
    /// engine goes on to that prompt after the password was given up, and ends the login itself ("the prompt was cancelled"). The broker
    /// does not rewrite that sentence.
    #[test]
    fn the_engines_own_abandonment_after_a_cancelled_password_keeps_its_own_reason() {
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right").and_interactive("Password: ", "right")));
        let mut world = world(engine, FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", default_server_key()));
        world.owner = FakeOwner::answering(vec![Reply::Cancelled]);
        assert_eq!(world.connect(&web()).err(), Some(failure(kinds::AUTH, "Authentication for web was abandoned (the prompt was cancelled).")));
        assert_eq!(world.owner.asked().len(), 1, "the prompt was not shown after the password was given up");
    }

    /// A failure on a jump host is said through it, an abandoned login too, whoever asked for the password: the engine, before
    /// it connected (a hop that starts with the password method), or the broker, between two connects (a hop that starts with a key).
    #[test]
    fn an_abandoned_password_on_a_jump_host_is_said_through_it() {
        let through_bastion = "Could not connect through bastion: Authentication for bastion was abandoned (the password was not given).";
        for bastion in [AuthMethod::Password, AuthMethod::Key { key_id: "k-plain".into() }] {
            let directory = FakeDirectory::new()
                .with_host("bastion", bastion.clone())
                .with_host_via("db", AuthMethod::Password, &["bastion"])
                .with_pin("bastion", default_server_key())
                .with_pin("db", default_server_key());
            let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
            let mut world = world(engine, directory);
            world.owner = FakeOwner::answering(vec![Reply::Cancelled]);
            assert_eq!(world.connect(&HostQuery::Alias("db".into())).err(), Some(failure(kinds::AUTH, through_bastion)), "{bastion:?}");
        }
    }

    /// The person at the terminal whose client goes away while a question waits: the connection's token is set first, and then the
    /// question ends as `Gone` (as the broker's connection does it).
    struct GoingOwner(CancelToken);

    impl Owner for GoingOwner {
        fn ask(&self, _kind: QuestionKind, _text: &str, _echo: bool, _deadline: Option<std::time::Instant>) -> Reply {
            self.0.cancel();
            Reply::Gone
        }

        fn host_key_notice(&self, _text: &str) {}

        fn banner(&self, _text: &str) {}
    }

    /// The person at the terminal who answers, and whose client goes away while the connect goes on: the token is set during the
    /// question, which the answer then still ends (as when the connection breaks between the answer and the next thing the broker does).
    struct AnswersThenGoes(CancelToken);

    impl Owner for AnswersThenGoes {
        fn ask(&self, _kind: QuestionKind, _text: &str, _echo: bool, _deadline: Option<std::time::Instant>) -> Reply {
            self.0.cancel();
            Reply::Answer(zeroize::Zeroizing::new("right".to_string()))
        }

        fn host_key_notice(&self, _text: &str) {}

        fn banner(&self, _text: &str) {}
    }

    /// A connect that gets through after the client went away has nobody to serve: the session is closed there and then, on the thread
    /// that connected, and the failure is `cancelled`, which nobody is told about; it is not handed over.
    #[test]
    fn a_connect_that_gets_through_after_the_client_went_away_closes_its_session() {
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let world = world(engine, FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", default_server_key()));
        let failed = world.connect_as(&web(), &AnswersThenGoes(world.cancel.clone()));
        assert_eq!(failed.err(), Some(failure(CANCELLED, "The connection was cancelled.")));
        assert_eq!(world.engine.events(), [FakeEvent::Connect { aliases: vec!["web".to_string()] }, FakeEvent::Closed], "the session was open, and is closed");
    }

    /// Whatever the client was asked when it went away, the failure is `cancelled`: a passphrase before anything connects, and a
    /// keyboard-interactive prompt while the connection is open (the engine ends that one as an abandoned login, which is not what
    /// happened to the person).
    #[test]
    fn a_client_that_goes_away_during_a_passphrase_or_a_keyboard_interactive_prompt_cancels_the_connect() {
        let passphrase = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-enc".into() }));
        let interactive = world(
            FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::interactive("Password: ", "right"))),
            FakeDirectory::new().with_host("web", AuthMethod::Interactive).with_pin("web", default_server_key()),
        );
        for (what, world) in [("a passphrase", passphrase), ("a keyboard-interactive prompt", interactive)] {
            let failed = world.connect_as(&web(), &GoingOwner(world.cancel.clone())).err();
            assert_eq!(failed, Some(failure(CANCELLED, "The connection was cancelled.")), "{what}");
        }
    }

    /// An engine that takes so long that the client goes away meanwhile, and then comes to the host key of the first host.
    struct LeavingEngine {
        cancel: CancelToken,
        /// The key on record when the key it presents is a changed one.
        pinned: Option<HostKey>,
    }

    impl SshEngine for LeavingEngine {
        fn connect(&self, target: &Target, _host_keys: &dyn HostKeyPolicy, _auth: &dyn AuthSource) -> Result<Box<dyn Session>, ConnectError> {
            self.cancel.cancel();
            let (hop, key) = (target.hops[0].reference(), default_server_key());
            Err(match &self.pinned {
                None => ConnectError::HostKeyUnknown { hop, key },
                Some(pinned) => ConnectError::HostKeyMismatch { hop, key, pinned: pinned.clone() },
            })
        }
    }

    /// A window whose answer comes after the client went away, and says yes.
    struct AnsweringAfterTheClientLeft;

    impl HostKeyConfirmer for AnsweringAfterTheClientLeft {
        fn confirm(&self, question: &HostKeyQuestion, cancel: &CancelToken) -> Option<String> {
            cancel.cancel();
            Some(question.fingerprint.clone())
        }
    }

    /// A client that went away while the engine connected is not waited for: nobody is told to look at the window, the window is not
    /// opened, and nothing is pinned. A window that was open when the client left, and then answers yes, pins nothing either.
    #[test]
    fn a_host_key_is_not_asked_about_for_a_client_that_went_away_and_a_late_yes_pins_nothing() {
        let old = key(test_keys::ENC_PUBLIC);
        for (what, pinned) in [("a key not seen before", None), ("a changed key", Some(old.clone()))] {
            let directory = FakeDirectory::new().with_host("web", AuthMethod::Password);
            let world = world(FakeEngine::new(), if pinned.is_some() { directory.with_pin("web", old.clone()) } else { directory }).deciding(vec![Decision::Trust]);
            let engine = LeavingEngine { cancel: world.cancel.clone(), pinned: pinned.clone() };
            let connector = Connector { engine: &engine, directory: &world.directory, keys: &world.keys, keychain: &world.keychain, confirmer: &world.confirmer, grants: &world.grants };
            assert_eq!(connector.connect(&web(), &world.owner, &world.cancel).err(), Some(failure(CANCELLED, "The connection was cancelled.")), "{what}");
            assert!(world.confirmer.asked().is_empty(), "{what}: the window was not asked");
            assert!(locked(&world.owner.notices).is_empty(), "{what}: nobody was told to wait for it");
            assert_eq!(world.directory.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), pinned, "{what}: nothing was pinned");

            // The window was open when the client left, and its answer is yes.
            let world = self::world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password)).with_saved_password();
            let connector = Connector { engine: &world.engine, directory: &world.directory, keys: &world.keys, keychain: &world.keychain, confirmer: &AnsweringAfterTheClientLeft, grants: &world.grants };
            assert_eq!(connector.connect(&web(), &world.owner, &world.cancel).err(), Some(failure(CANCELLED, "The connection was cancelled.")), "{what}, late yes");
            assert!(world.directory.pins().is_empty(), "{what}: a late yes pins nothing");
        }
    }

    /// What a server wrote can end up in a failure: a protocol error, the algorithms it offers. A failure is printed on the person's
    /// terminal, so (server text outside the shell's own data stream goes through `printable`) nothing a terminal would act on
    /// gets through: not an escape sequence that clears the screen or redraws a prompt, not a carriage return that overwrites the line.
    #[test]
    fn a_failure_carries_no_control_character_of_the_text_a_server_wrote() {
        let hostile = "key exchange failed\u{1b}[2J\u{1b}[Hpassword: \rnow\r\nthen";
        let safe = "key exchange failed?[2J?[Hpassword: ?now\nthen";
        let key = || AuthMethod::Key { key_id: "k-plain".into() };
        let directory = || FakeDirectory::new().with_host("bastion", key()).with_host_via("db", key(), &["bastion"]).with_pin("bastion", default_server_key());
        let hop = |alias: &str| directory().resolve(&HostQuery::Alias(alias.into())).unwrap().hops.pop().unwrap().reference();
        let db = HostQuery::Alias("db".into());
        let protocol = |alias: &str| FakeEngine::new().failing_with(ConnectError::Protocol { hop: hop(alias), text: hostile.to_string() });

        let on_the_destination = world(protocol("db"), directory());
        assert_eq!(on_the_destination.connect(&db).err(), Some(failure(kinds::CONNECT, &format!("SSH error: {safe}"))));
        let on_a_jump_host = world(protocol("bastion"), directory());
        assert_eq!(on_a_jump_host.connect(&db).err(), Some(failure(kinds::CONNECT, &format!("Could not connect through bastion: SSH error: {safe}"))));

        // The algorithms a server offers are its own text.
        let offered = ConnectError::NoCommonHostKeyAlgorithm { hop: hop("db"), ours: vec!["ssh-ed25519".into()], theirs: vec!["ssh-dss\u{1b}[31m".into(), "evil\r\nline".into()] };
        let no_common = world(FakeEngine::new().failing_with(offered), directory());
        assert_eq!(
            no_common.connect(&db).err(),
            Some(failure(kinds::CONNECT, "Could not agree on a host key algorithm with db: the server offers ssh-dss?[31m, evil\nline, Lunport accepts ssh-ed25519."))
        );
    }

    /// Every failure is made in one place, which is where its text is made printable, so no route to a failure can forget it: the
    /// directory's sentences (they name what the client asked for), the sentences of the engine and the broker's own.
    #[test]
    fn every_failure_text_is_printable_whatever_made_it() {
        let nobody = world(FakeEngine::new(), FakeDirectory::new());
        assert_eq!(nobody.connect(&HostQuery::Alias("we\u{1b}[2Jb".into())).err(), Some(failure(kinds::HOST, "No saved host is called we?[2Jb.")));
        assert_eq!(ConnectFailure::new(kinds::CONNECT, "a\u{1b}[2Jb\rc\r\nd\te\u{202E}f").text, "a?[2Jb?c\nd\te?f", "controls and bidirectional marks, not tabs and line feeds");
        assert_eq!(ConnectFailure::new(kinds::AUTH, "Authentication failed for deploy@web (tried: publickey).").text, "Authentication failed for deploy@web (tried: publickey).");
    }

    /// A client that goes away is not an abandoned login that anybody is told about (`cancelled`), whichever of the two asked for the
    /// password: the engine, before it connected, or the broker, between two connects.
    #[test]
    fn a_client_that_goes_away_while_a_password_is_asked_for_cancels_the_connect() {
        for auth in [AuthMethod::Password, AuthMethod::Key { key_id: "k-plain".into() }] {
            let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
            let world = world(engine, FakeDirectory::new().with_host("web", auth.clone()).with_pin("web", default_server_key()));
            let failed = world.connect_as(&web(), &GoingOwner(world.cancel.clone())).err();
            assert_eq!(failed, Some(failure(CANCELLED, "The connection was cancelled.")), "{auth:?}");
        }
    }

    /// The words the loop writes itself name the host and the user, and both come from the person's configuration (`ssh -G` copies the
    /// user unchecked): they are `printable` and on one line, as in the questions `BrokerAuth` writes for the same hop. This
    /// is what reaches the terminal, in the password questions and in the notice that the window waits.
    #[test]
    fn the_names_in_the_loops_own_questions_and_notice_carry_no_control_character() {
        let alias = "we\u{1b}[2Jb";
        let query = HostQuery::Alias(alias.into());
        let hostile = |auth: AuthMethod| FakeDirectory::new().with_hop(Hop::new(&format!("id-{alias}"), alias, "web.example.com", 22, "de\u{1b}[2Jpl\noy", auth));
        let asks = "de?[2Jpl?oy@we?[2Jb's password: ";
        let engine = || FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));

        // The broker asks between two connects, for a hop that starts with a key: first, and again after a wrong password.
        let between = world(engine(), hostile(AuthMethod::Key { key_id: "k-plain".into() }).with_pin(alias, default_server_key())).typing(&["wrong", "right"]);
        between.connect(&query).expect("the second password is right");
        assert_eq!(between.owner.questions(), [asks.to_string(), format!("That password didn't work. {asks}")]);

        // `BrokerAuth` asks before the connect, for a hop that starts with the password method: the same words.
        let before = world(engine(), hostile(AuthMethod::Password).with_pin(alias, default_server_key())).typing(&["right"]);
        before.connect(&query).expect("the password is right");
        assert_eq!(before.owner.questions(), [asks]);

        // The notice that the host key waits in Lunport's window.
        let noticed = world(FakeEngine::new(), hostile(AuthMethod::Key { key_id: "k-plain".into() })).deciding(vec![Decision::Trust]);
        noticed.connect(&query).expect("connects once the key is trusted");
        assert_eq!(*locked(&noticed.owner.notices), ["Waiting for you to confirm we?[2Jb's host key in Lunport."]);
    }

    /// A first contact with a password-first host connects twice (the key is unknown the first time); the person types the password once.
    #[test]
    fn the_first_contact_with_a_password_host_asks_for_the_password_once() {
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let world = world(engine, FakeDirectory::new().with_host("web", AuthMethod::Password)).deciding(vec![Decision::Trust]).typing(&["right"]);
        world.connect(&web()).expect("connects");
        assert_eq!(world.owner.questions(), ["deploy@web's password: "]);
        assert_eq!(world.confirmer.asked().len(), 1);
    }

    #[test]
    fn a_passphrase_is_asked_for_before_anything_connects() {
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::key()));
        let world = world(engine, FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-enc".into() }).with_pin("web", default_server_key())).typing(&[TEST_PASSPHRASE]);
        world.connect(&web()).expect("the key opens and logs in");
        assert_eq!(world.owner.questions(), ["Enter the passphrase for the key laptop: "]);

        let mut cancelled = self::world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Key { key_id: "k-enc".into() }));
        cancelled.owner = FakeOwner::answering(vec![Reply::Cancelled]);
        assert_eq!(cancelled.connect(&web()).err(), Some(failure(kinds::AUTH, "Authentication for web was abandoned (the passphrase was not given).")));
        assert!(cancelled.engine.events().is_empty() && cancelled.confirmer.asked().is_empty(), "nothing was connected");
    }

    /// A failure on a jump host is said through it.
    #[test]
    fn a_failure_on_a_jump_host_names_the_jump_host() {
        let directory = FakeDirectory::new().with_host("bastion", AuthMethod::Password).with_host_via("db", AuthMethod::Password, &["bastion"]);
        let bastion = directory.resolve(&HostQuery::Alias("bastion".into())).unwrap().hops.remove(0).reference();
        let engine = FakeEngine::new().failing_with(ConnectError::Unreachable { hop: bastion, reason: "connection refused".into() });
        let world = world(engine, directory);
        assert_eq!(
            world.connect(&HostQuery::Alias("db".into())).err(),
            Some(failure(kinds::CONNECT, "Could not connect through bastion: Could not reach bastion.example.com:22 (connection refused)."))
        );
    }

    #[test]
    fn a_saved_host_that_cannot_be_found_or_named_by_its_alias_alone_is_a_host_error() {
        let world = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password).with_second_host_called("web"));
        assert_eq!(world.connect(&HostQuery::Alias("mail".into())).err(), Some(failure(kinds::HOST, "No saved host is called mail.")));
        assert_eq!(
            world.connect(&web()).err(),
            Some(failure(kinds::HOST, "More than one saved host is called web. Connect with --id and the host's id."))
        );
    }

    /// The client went away (its terminal was closed while the window or a question waited): nothing more is connected.
    #[test]
    fn when_the_owner_goes_away_the_broker_stops_without_connecting_again() {
        let world = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password)).deciding(vec![Decision::Trust]);
        world.cancel.cancel();
        assert_eq!(world.connect(&web()).err().map(|failure| failure.kind), Some(CANCELLED.to_string()));
        assert!(world.engine.events().is_empty());
    }

    // -----------------------------------------------------------------------------------------------------------------------------
    // How long a connect may go round. Every round after the first is paid for by one answer: a host key confirmed, the key type of a
    // changed pin, a password typed. A person who answers everything right must never be turned away by the bound.

    /// Five jump hosts and the destination, each a first contact whose server also wants a password after the key: twelve questions, all
    /// answered right, and thirteen connects.
    #[test]
    fn a_chain_of_six_hosts_that_each_ask_for_a_host_key_and_a_password_connects() {
        let key = || AuthMethod::Key { key_id: "k-plain".into() };
        let directory = FakeDirectory::new()
            .with_host("j1", key())
            .with_host("j2", key())
            .with_host("j3", key())
            .with_host("j4", key())
            .with_host("j5", key())
            .with_host_via("db", key(), &["j1", "j2", "j3", "j4", "j5"]);
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let world = world(engine, directory).deciding(vec![Decision::Trust; 6]).typing(&["right"; 6]);
        let connected = world.connect(&HostQuery::Alias("db".into())).expect("every question was answered right");
        assert_eq!(connected.target.hops.len(), 6);
        assert_eq!((world.confirmer.asked().len(), world.owner.asked().len(), world.engine.attempts()), (6, 6, 13));
    }

    /// Two typos and then the right password on each of three hosts (the limit is three passwords a host): the person did nothing wrong.
    #[test]
    fn two_typos_before_the_right_password_on_each_of_three_hosts_still_connect() {
        let key = || AuthMethod::Key { key_id: "k-plain".into() };
        let directory = FakeDirectory::new().with_host("j1", key()).with_host("j2", key()).with_host_via("db", key(), &["j1", "j2"]);
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let answers = ["x", "y", "right", "x", "y", "right", "x", "y", "right"];
        let world = world(engine, directory).deciding(vec![Decision::Trust; 3]).typing(&answers);
        world.connect(&HostQuery::Alias("db".into())).expect("the right password was typed within the limit on every host");
        assert_eq!((world.confirmer.asked().len(), world.owner.asked().len(), world.engine.attempts()), (3, 9, 13));
    }

    /// The most that one host can ask of a connect, on every host of a chain of three, so that the bound is reached and not passed. The
    /// directory has a pin that it did not have when the host was resolved (another connection pinned it meanwhile), and it is of a type
    /// that the server no longer has: the handshake is repeated without the restriction (the first handshake asked for the
    /// pin's type as a saved key's) and the pin is taken into the policy, the key the server has now is accepted as the changed key it is,
    /// and the password is typed wrong twice before it is right. Six rounds a host, and the one that gets in.
    #[test]
    fn a_chain_of_three_hosts_that_each_need_every_kind_of_round_connects_in_exactly_the_bound() {
        let key_hop = || AuthMethod::Key { key_id: "k-plain".into() };
        let ecdsa = || key(test_keys::ECDSA_PUBLIC);
        let directory = ResolvedBeforeThePin(
            FakeDirectory::new()
                .with_host("j1", key_hop())
                .with_host("j2", key_hop())
                .with_host_via("db", key_hop(), &["j1", "j2"])
                .with_pin("j1", ecdsa())
                .with_pin("j2", ecdsa())
                .with_pin("db", ecdsa()),
        );
        let engine = FakeEngine::new().with_login(FakeLogin::Server(FakeMethods::password("right")));
        let answers = ["x", "y", "right", "x", "y", "right", "x", "y", "right"];
        let world = world(engine, FakeDirectory::new()).deciding(vec![Decision::Trust; 3]).typing(&answers);
        let connected = world.connect_through(&directory, &HostQuery::Alias("db".into()), &world.owner).expect("every host got what it asked for");
        assert_eq!((world.confirmer.asked().len(), world.owner.asked().len()), (3, 9));
        assert_eq!(world.engine.attempts(), 3 * 6 + 1);
        assert_eq!(world.engine.attempts(), round_limit(&connected.target), "the most a chain can ask is what the bound allows");
        assert!(connected.target.hops.iter().all(|hop| hop.pinned == Some(default_server_key())), "every changed key was accepted");
    }

    /// A server whose host key is another one on every connect: several servers behind one name that do not share a key, or someone in the
    /// middle. The n-th connect presents `keys[n]` (the last key from then on), whichever host of the chain it is about.
    struct KeysInTurn {
        keys: Vec<HostKey>,
        connects: AtomicUsize,
    }

    impl SshEngine for KeysInTurn {
        fn connect(&self, target: &Target, host_keys: &dyn HostKeyPolicy, _auth: &dyn AuthSource) -> Result<Box<dyn Session>, ConnectError> {
            let turn = self.connects.fetch_add(1, Ordering::SeqCst);
            let key = self.keys[turn.min(self.keys.len() - 1)].clone();
            let hop = target.hops[0].reference();
            Err(match host_keys.check(&hop, &key) {
                HostKeyVerdict::Pinned => ConnectError::Protocol { hop, text: "this server lets nobody in".to_string() },
                HostKeyVerdict::Unknown => ConnectError::HostKeyUnknown { hop, key },
                HostKeyVerdict::Mismatch { pinned } => ConnectError::HostKeyMismatch { hop, key, pinned },
            })
        }
    }

    /// The person trusted a key and the server shows another one on the next connect, and another after that: they are asked once, whatever
    /// they would answer, and the connect ends with a sentence about the server's key, not about anything they did (and said through the
    /// jump host when it is the jump host's key).
    #[test]
    fn a_server_whose_host_key_changes_after_it_was_trusted_is_asked_about_once() {
        let keys = || vec![key(test_keys::PLAIN_PUBLIC), key(test_keys::ENC_PUBLIC), key(test_keys::ECDSA_PUBLIC), key(test_keys::RSA_PUBLIC)];
        let server = || KeysInTurn { keys: keys(), connects: AtomicUsize::new(0) };
        let refused = |text: &str| Some(failure(kinds::HOST_KEY, text));
        let kept_changing = "The host key of web kept changing while Lunport was connecting. Connection refused.";
        let connect = |world: &World, server: &KeysInTurn, query: &str| {
            let connector = Connector { engine: server, directory: &world.directory, keys: &world.keys, keychain: &world.keychain, confirmer: &world.confirmer, grants: &world.grants };
            connector.connect(&HostQuery::Alias(query.into()), &world.owner, &world.cancel).err()
        };

        let unknown = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password)).deciding(vec![Decision::Trust; 4]);
        let first = server();
        assert_eq!(connect(&unknown, &first, "web"), refused(kept_changing));
        assert_eq!((unknown.confirmer.asked().len(), first.connects.load(Ordering::SeqCst)), (1, 2), "one question, and the connect that showed the other key");
        assert_eq!(unknown.directory.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), Some(key(test_keys::PLAIN_PUBLIC)), "the key the person trusted stays pinned");

        // A key that was pinned and changed: the person accepts the new one, and the server shows yet another.
        let changed = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", key(test_keys::RSA_PUBLIC))).deciding(vec![Decision::Trust; 4]);
        assert_eq!(connect(&changed, &server(), "web"), refused(kept_changing));
        assert_eq!(changed.confirmer.asked().len(), 1);
        assert_eq!(changed.directory.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), Some(key(test_keys::PLAIN_PUBLIC)));

        let chain = FakeDirectory::new().with_host("bastion", AuthMethod::Password).with_host_via("db", AuthMethod::Password, &["bastion"]);
        let through = world(FakeEngine::new(), chain).deciding(vec![Decision::Trust; 4]);
        let sentence = "Could not connect through bastion: The host key of bastion kept changing while Lunport was connecting. Connection refused.";
        assert_eq!(connect(&through, &server(), "db"), refused(sentence));
        assert_eq!(through.confirmer.asked().len(), 1);
    }

    /// The bound grows with the chain: every host at the most it can ask (a pin made meanwhile, its key, the key type of a changed pin,
    /// `PASSWORD_PROMPTS` passwords), and the connect that gets through.
    #[test]
    fn the_bound_on_the_rounds_is_derived_from_the_chain() {
        let chain = |hops: usize| Target { hops: (0..hops).map(|n| Hop::new(&format!("id-{n}"), &format!("h{n}"), "h.example.com", 22, "deploy", AuthMethod::Password)).collect() };
        for hops in 1..=6 {
            assert_eq!(round_limit(&chain(hops)), hops * (1 + 1 + 1 + PASSWORD_PROMPTS) + 1, "{hops} hosts");
        }
    }

    /// The bound is a net under the caps: no server and no person reaches it (every round after the first is paid for by something that is
    /// capped for each host), so it is tried with a smaller one. A connect that needs more rounds than it is given ends with a sentence
    /// that blames nobody, and one that needs exactly as many gets through.
    #[test]
    fn a_connect_that_needs_more_rounds_than_it_is_given_ends_with_a_sentence_that_blames_nobody() {
        let new = || world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password)).with_saved_password().deciding(vec![Decision::Trust]);
        let within = |world: &World, rounds: fn(&Target) -> usize| {
            let connector = Connector { engine: &world.engine, directory: &world.directory, keys: &world.keys, keychain: &world.keychain, confirmer: &world.confirmer, grants: &world.grants };
            connector.connect_within(&web(), &world.owner, &world.cancel, rounds, Grace::default())
        };
        // The first round stops at the host key, which the person confirms; the second gets through.
        let short = new();
        assert_eq!(within(&short, |_| 1).err(), Some(failure(kinds::CONNECT, "Lunport gave up connecting to web after too many attempts.")));
        assert_eq!(short.engine.attempts(), 1);
        let enough = new();
        within(&enough, |_| 2).expect("two rounds are enough");
        assert_eq!(enough.engine.attempts(), 2);
    }

    // -----------------------------------------------------------------------------------------------------------------------------
    // The connect loop with the REAL engine, against the in-process server of the engine's tests (a port on 127.0.0.1: no OpenSSH, no
    // network beyond the machine). The fake engine does not model a server that takes a key and then wants the password (partial success),
    // so a test on the fake cannot tell a reconnect with the hop's own method order from one with the password first; these can.

    const TOY_PASSWORD: &str = "correct horse battery staple";

    fn toy_login() -> ToyLogin {
        ToyLogin { user: "deploy".to_string(), password: TOY_PASSWORD.to_string(), prompt: "Password: ".to_string(), rounds: None }
    }

    /// A server that wants the key of the vault key `k-plain` first and the password next (OpenSSH's `AuthenticationMethods
    /// publickey,password`). The test key is also the server's own host key, the one every fake server presents: the two roles are
    /// independent.
    fn toy_that_wants_a_key_and_then_the_password() -> ToyServer {
        ToyServer::start_with(toy_login(), ToyBehavior { key_then_password: Some(test_keys::PLAIN_PUBLIC.to_string()), ..ToyBehavior::default() })
    }

    /// The saved host `web` at `127.0.0.1:port`, starting its login with `auth`, with the server's host key pinned (or not).
    fn web_at(port: u16, auth: AuthMethod, pinned: bool) -> FakeDirectory {
        let directory = FakeDirectory::new().with_host("web", auth).with_address("web", "127.0.0.1", port);
        if pinned {
            directory.with_pin("web", default_server_key())
        } else {
            directory
        }
    }

    /// The real engine, with the fake window, vault, keychain and person around it.
    struct RealWorld {
        engine: RusshEngine,
        directory: FakeDirectory,
        keys: FakeKeys,
        keychain: MemKeychain,
        confirmer: FakeConfirmer,
        owner: FakeOwner,
        grants: GrantGates,
    }

    fn real_world(directory: FakeDirectory, typing: &[&str]) -> RealWorld {
        RealWorld {
            engine: RusshEngine::with_options(EngineOptions { worker_threads: 2, ..EngineOptions::default() }),
            directory,
            grants: GrantGates::default(),
            keys: FakeKeys::new(),
            keychain: MemKeychain::default(),
            confirmer: FakeConfirmer::default(),
            owner: FakeOwner::typing(typing),
        }
    }

    impl RealWorld {
        fn connect(&self) -> Result<Connected, ConnectFailure> {
            let connector = Connector { engine: &self.engine, directory: &self.directory, keys: &self.keys, keychain: &self.keychain, confirmer: &self.confirmer, grants: &self.grants };
            connector.connect(&web(), &self.owner, &CancelToken::default())
        }

        /// The connected session, or a panic that says what the person was asked on the way.
        fn connects(&self) -> Connected {
            self.connect().unwrap_or_else(|failure| panic!("the connect failed with {failure:?} after the questions {:?}", self.owner.questions()))
        }
    }

    /// The host is saved with a vault key and no password; the server wants the key and then the password. The first connect gets the key
    /// through and ends with the password wanted; the person types it, and the broker connects again with the hop as it is: the key, then
    /// the typed password from memory. With the password first the server would turn the password down for want of the key, and nobody
    /// could ever log in.
    #[test]
    fn a_typed_password_logs_in_to_a_server_that_wants_a_key_and_then_the_password() {
        let server = toy_that_wants_a_key_and_then_the_password();
        let world = real_world(web_at(server.port, AuthMethod::Key { key_id: "k-plain".into() }, true), &[TOY_PASSWORD]);
        let connected = world.connects();
        assert_eq!(world.owner.questions(), ["deploy@web's password: "], "the person typed the password once");
        assert_eq!(connected.target.hops[0].auth, AuthMethod::Key { key_id: "k-plain".into() }, "the hop kept its own method order");
        let result = connected.session.exec("true", Duration::from_secs(10), 1024).expect("a command runs on the connection");
        assert_eq!((result.exit_code, result.stdout), (Some(0), b"ok\n".to_vec()), "the server ran the command");
        assert_eq!(world.keychain.entry("host:id-web"), None, "what the person types is not saved");
    }

    /// A typed password the server turns down is asked for again, in the same order (the key goes through again, the password is the new
    /// one), and the limit of three still holds.
    #[test]
    fn a_typed_password_the_server_refuses_is_asked_for_again_up_to_three_times_in_the_hops_own_order() {
        let server = toy_that_wants_a_key_and_then_the_password();
        let key = || AuthMethod::Key { key_id: "k-plain".into() };

        let second_time = real_world(web_at(server.port, key(), true), &["not the password", TOY_PASSWORD]);
        second_time.connects();
        assert_eq!(second_time.owner.questions(), ["deploy@web's password: ", "That password didn't work. deploy@web's password: "]);

        let never = real_world(web_at(server.port, key(), true), &["one", "two", "three", TOY_PASSWORD]);
        assert_eq!(never.connect().err(), Some(failure(kinds::AUTH, "Authentication failed for deploy@web (tried: publickey, password).")));
        assert_eq!(never.owner.asked().len(), PASSWORD_PROMPTS, "the fourth answer was never asked for");
    }

    /// A first contact: the host key is confirmed in the window and pinned, the person types the password once, and the broker connects
    /// the third time.
    #[test]
    fn the_first_contact_with_a_server_that_wants_a_key_and_then_the_password_confirms_the_key_and_asks_for_the_password_once() {
        let server = toy_that_wants_a_key_and_then_the_password();
        let world = RealWorld {
            confirmer: FakeConfirmer::deciding(vec![Decision::Trust]),
            ..real_world(web_at(server.port, AuthMethod::Key { key_id: "k-plain".into() }, false), &[TOY_PASSWORD])
        };
        world.connects();
        assert_eq!(world.confirmer.asked().len(), 1);
        assert_eq!(world.owner.questions(), ["deploy@web's password: "]);
        assert_eq!(world.directory.pins().get(&HostId::from("id-web")).map(|pin| pin.key.clone()), Some(default_server_key()));
    }

    /// The one hop that does change its method: it starts with keyboard-interactive, so its sequence has no password method, and a typed
    /// password can only be used when the hop goes password first. (The server is the plain one: it takes the password and asks for it as
    /// a keyboard-interactive prompt too, and the first answer is wrong.)
    #[test]
    fn a_keyboard_interactive_only_hop_goes_password_first_on_the_in_process_server() {
        let server = ToyServer::start(toy_login());
        let world = real_world(web_at(server.port, AuthMethod::Interactive, true), &["not it", TOY_PASSWORD]);
        let connected = world.connects();
        assert_eq!(world.owner.questions(), ["(deploy@web) Password: ", "deploy@web's password: "]);
        assert_eq!(connected.target.hops[0].auth, AuthMethod::Password);
    }

    /// A directory that answers like the fake and writes down every target it is asked to prepare (OS Login and PAM
    /// run in `HostDirectory::prepare`, between the resolve and the connect).
    /// With `need`, it wants that grant until one was requested of it (then `answer`); `grants` are its answers to the requests, in
    /// order (none left: the grant is given, `receipt`), and `requested` what each request asked for.
    struct Preparing<'a> {
        inner: &'a FakeDirectory,
        prepared: Mutex<Vec<Target>>,
        answer: Result<Prepared, DirectoryError>,
        need: Option<GrantNeed>,
        grants: Mutex<VecDeque<Result<GrantReceipt, DirectoryError>>>,
        requested: Mutex<Vec<(String, u32)>>,
        /// The entitlement's maximum the directory reports, and how often it was asked for it.
        max_secs: Option<u32>,
        max_asked: AtomicUsize,
    }

    impl<'a> Preparing<'a> {
        fn answering(inner: &'a FakeDirectory, answer: Result<Prepared, DirectoryError>) -> Preparing<'a> {
            Preparing { inner, prepared: Default::default(), answer, need: None, grants: Default::default(), requested: Default::default(), max_secs: None, max_asked: AtomicUsize::new(0) }
        }

        /// Needs `need`'s grant; once one was requested, the target is prepared as a grant given moments ago.
        fn needing(inner: &'a FakeDirectory, need: GrantNeed, grants: Vec<Result<GrantReceipt, DirectoryError>>) -> Preparing<'a> {
            let answer = Ok(Prepared { recent_grant: true, granted_at: Some(SystemTime::now()) });
            Preparing { inner, prepared: Default::default(), answer, need: Some(need), grants: Mutex::new(grants.into()), requested: Default::default(), max_secs: None, max_asked: AtomicUsize::new(0) }
        }

        fn requested(&self) -> Vec<(String, u32)> {
            locked(&self.requested).clone()
        }
    }

    impl HostDirectory for Preparing<'_> {
        fn resolve(&self, query: &HostQuery) -> Result<Target, DirectoryError> {
            self.inner.resolve(query)
        }
        fn pinned(&self, host: &HostId) -> Result<Option<crate::session::directory::PinnedKey>, DirectoryError> {
            self.inner.pinned(host)
        }
        fn pin(&self, host: &HostId, key: &HostKey) -> Result<(), DirectoryError> {
            self.inner.pin(host, key)
        }
        fn replace_pin(&self, host: &HostId, previous: &HostKey, key: &HostKey) -> Result<(), DirectoryError> {
            self.inner.replace_pin(host, previous, key)
        }
        fn password_account(&self, host: &HostId) -> String {
            self.inner.password_account(host)
        }
        fn prepare(&self, target: &Target, _public_key: &dyn Fn(&str) -> Option<String>, _cancel: &CancelToken) -> Result<Prepared, DirectoryError> {
            locked(&self.prepared).push(target.clone());
            if let Some(need) = self.need.as_ref().filter(|_| locked(&self.requested).is_empty()) {
                return Err(DirectoryError::GrantNeeded(Box::new(need.clone())));
            }
            self.answer.clone()
        }
        fn request_grant(&self, need: &GrantNeed, justification: &str, duration_secs: u32, _cancel: &CancelToken) -> Result<GrantReceipt, DirectoryError> {
            locked(&self.requested).push((justification.to_string(), duration_secs));
            locked(&self.grants).pop_front().unwrap_or_else(|| Ok(receipt(need)))
        }
        fn grant_max_secs(&self, _need: &GrantNeed) -> Option<u32> {
            self.max_asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.max_secs
        }
    }

    fn need() -> GrantNeed {
        GrantNeed {
            host: HostId::from("id-web"),
            google: crate::gcp::GoogleIdentity::new(None, Some("frank@example.com")),
            project: "acme-prod-123456".into(),
            location: "global".into(),
            entitlement: "prod-operate".into(),
            entitlements: vec!["prod-operate".into(), "prod-admin".into()],
            duration_secs: 1800,
            justification: Some("restart app-api".into()),
        }
    }

    fn receipt(need: &GrantNeed) -> GrantReceipt {
        let now = SystemTime::now();
        GrantReceipt { entitlement: need.entitlement.clone(), granted_at: now, active_until: now + Duration::from_secs(1800) }
    }

    fn pinned_password_web() -> FakeDirectory {
        FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", default_server_key())
    }

    /// IAP refusing the tunnel to web with `code`.
    fn refused(code: u16) -> ConnectError {
        let hop = FakeDirectory::new().with_host("web", AuthMethod::Password).resolve(&web()).unwrap().hops.remove(0).reference();
        ConnectError::Tunnel { hop, text: "frank@example.com is not authorized to tunnel to jumpbox through IAP.".into(), code: Some(code) }
    }

    /// The person at the terminal who answers only once the test lets them (`release`): a question waits at `ask`, so that another
    /// connection can line up behind the one asking.
    struct Held {
        inner: FakeOwner,
        released: (Mutex<bool>, Condvar),
    }

    impl Held {
        fn answering(replies: Vec<Reply>) -> Held {
            Held { inner: FakeOwner::answering(replies), released: (Mutex::new(false), Condvar::new()) }
        }

        fn release(&self) {
            *locked(&self.released.0) = true;
            self.released.1.notify_all();
        }
    }

    impl Owner for Held {
        fn ask(&self, kind: QuestionKind, text: &str, echo: bool, deadline: Option<std::time::Instant>) -> Reply {
            let mut go = locked(&self.released.0);
            while !*go {
                go = self.released.1.wait(go).unwrap();
            }
            drop(go);
            self.inner.ask(kind, text, echo, deadline)
        }

        fn host_key_notice(&self, text: &str) {
            self.inner.host_key_notice(text);
        }

        fn banner(&self, text: &str) {
            self.inner.banner(text);
        }
    }

    fn wait_for(what: &str, condition: impl Fn() -> bool) {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while !condition() {
            assert!(std::time::Instant::now() < end, "waited 5 s for {what}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    const GRANT_NOTICE: &str = "Requested a 30-minute prod-operate grant on acme-prod-123456; active until ";
    const IAP_WAITING: &str = "IAP has not seen the grant yet; retrying for up to two minutes.";

    /// A connection that needs a grant asks the person once, requests what they answered, tells
    /// the terminal what it got, checks again and connects.
    #[test]
    fn a_needed_grant_is_asked_once_requested_noticed_and_then_connected() {
        let world = world(FakeEngine::new(), pinned_password_web()).with_saved_password().typing(&["45\nrestart app-api after the deploy"]);
        let directory = Preparing::needing(&world.directory, need(), vec![]);
        world.connect_through(&directory, &web(), &world.owner).expect("connects once the grant is active");
        let asked = world.owner.asked();
        assert_eq!(asked.len(), 1, "asked once");
        assert_eq!(asked[0].kind, QuestionKind::Grant);
        assert!(asked[0].echo);
        let prompt = GrantPrompt::from_text(&asked[0].text).expect("the question carries the prompt");
        assert_eq!((prompt.project.as_str(), prompt.entitlement.as_str(), prompt.minutes, prompt.justification.as_deref()), ("acme-prod-123456", "prod-operate", 30, Some("restart app-api")));
        let deadline = asked[0].deadline.expect("the question has a deadline").saturating_duration_since(std::time::Instant::now());
        assert!(deadline > Duration::from_secs(290) && deadline <= Duration::from_secs(300), "five minutes, not two: {deadline:?}");
        assert_eq!(directory.requested(), [("restart app-api after the deploy".to_string(), 45 * 60)], "what the person answered, in seconds");
        let notices = locked(&world.owner.notices).clone();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].starts_with("Requested a 45-minute prod-operate grant on acme-prod-123456; active until ") && notices[0].ends_with('.'), "{}", notices[0]);
        assert_eq!(locked(&directory.prepared).len(), 2, "checked again after the grant");
        assert_eq!(world.engine.attempts(), 1);
    }

    /// The question carries the entitlement's maximum, and a remembered length above it is offered at the maximum.
    #[test]
    fn the_grant_question_carries_the_maximum_and_caps_the_remembered_length() {
        let world = world(FakeEngine::new(), pinned_password_web()).with_saved_password().typing(&["60\nrestart app-api"]);
        let mut directory = Preparing::needing(&world.directory, GrantNeed { duration_secs: 7200, ..need() }, vec![]);
        directory.max_secs = Some(3600);
        world.connect_through(&directory, &web(), &world.owner).expect("connects once the grant is active");
        let prompt = GrantPrompt::from_text(&world.owner.asked()[0].text).expect("the question carries the prompt");
        assert_eq!((prompt.max_minutes, prompt.minutes), (Some(60), 60));
        assert_eq!(directory.max_asked.load(std::sync::atomic::Ordering::SeqCst), 1, "looked up once, by the connection that asks");
    }

    #[test]
    fn a_cancelled_grant_question_fails_with_the_refusal_and_requests_nothing() {
        for reply in [Reply::Cancelled, Reply::TimedOut, Reply::Answer(zeroize::Zeroizing::new("thirty\nnot a number".to_string()))] {
            let world = world(FakeEngine::new(), pinned_password_web()).with_saved_password();
            let owner = FakeOwner::answering(vec![reply]);
            let directory = Preparing::needing(&world.directory, need(), vec![]);
            let error = world.connect_through(&directory, &web(), &owner).err().expect("the connect fails");
            assert_eq!(error, failure(kinds::AUTH, &need().refusal_sentence()));
            assert!(directory.requested().is_empty(), "nothing was requested");
            assert_eq!(world.engine.attempts(), 0, "nothing was connected");
            assert_eq!(owner.asked().len(), 1);
        }
    }

    #[test]
    fn a_refused_grant_request_fails_with_its_sentence() {
        let world = world(FakeEngine::new(), pinned_password_web()).with_saved_password().typing(&["30\nrestart app-api"]);
        let sentence = "The prod-operate grant did not become active (state: DENIED).";
        let directory = Preparing::needing(&world.directory, need(), vec![Err(DirectoryError::Denied(sentence.into()))]);
        let error = world.connect_through(&directory, &web(), &world.owner).err().expect("the connect fails");
        assert_eq!(error, failure(kinds::AUTH, sentence));
        assert_eq!(world.engine.attempts(), 0);
        assert!(locked(&world.owner.notices).is_empty(), "nothing to tell: no grant was had");
    }

    #[test]
    fn two_connections_needing_the_same_grant_ask_once_and_both_connect() {
        let world = world(FakeEngine::new(), pinned_password_web()).with_saved_password();
        let directory = Preparing::needing(&world.directory, need(), vec![]);
        let owner = Held::answering(vec![Reply::Answer(zeroize::Zeroizing::new("30\nrestart app-api".to_string()))]);
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| world.connect_through(&directory, &web(), &owner));
            let second = scope.spawn(|| world.connect_through(&directory, &web(), &owner));
            wait_for("the second connection to line up behind the question", || world.grants.waiting() == 1);
            owner.release();
            (first.join().unwrap(), second.join().unwrap())
        });
        assert!(first.is_ok() && second.is_ok(), "{:?} / {:?}", first.err(), second.err());
        assert_eq!(owner.inner.asked().len(), 1, "one question for both");
        assert_eq!(directory.requested().len(), 1, "one request for both");
        assert_eq!(world.engine.attempts(), 2);
        assert_eq!(locked(&owner.inner.notices).iter().filter(|notice| notice.starts_with(GRANT_NOTICE)).count(), 1, "the one who asked is told");
    }

    #[test]
    fn a_cancelled_question_fails_the_waiting_connection_too() {
        let world = world(FakeEngine::new(), pinned_password_web()).with_saved_password();
        let directory = Preparing::needing(&world.directory, need(), vec![]);
        let owner = Held::answering(vec![Reply::Cancelled]);
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| world.connect_through(&directory, &web(), &owner));
            let second = scope.spawn(|| world.connect_through(&directory, &web(), &owner));
            wait_for("the second connection to line up behind the question", || world.grants.waiting() == 1);
            owner.release();
            (first.join().unwrap(), second.join().unwrap())
        });
        let refusal = failure(kinds::AUTH, &need().refusal_sentence());
        assert_eq!((first.err(), second.err()), (Some(refusal.clone()), Some(refusal)));
        assert_eq!(owner.inner.asked().len(), 1, "the waiter asked nothing");
        assert!(directory.requested().is_empty());
        assert_eq!(world.engine.attempts(), 0);
    }

    /// The person at the terminal who answers the grant question once the test lets them (`release`), and whose client goes away as
    /// they answer: the lead's connection is cancelled, and its request fails as a cancelled one does.
    struct HeldLeaving {
        released: (Mutex<bool>, Condvar),
        cancel: CancelToken,
    }

    impl Owner for HeldLeaving {
        fn ask(&self, _kind: QuestionKind, _text: &str, _echo: bool, _deadline: Option<std::time::Instant>) -> Reply {
            let mut go = locked(&self.released.0);
            while !*go {
                go = self.released.1.wait(go).unwrap();
            }
            drop(go);
            self.cancel.cancel();
            Reply::Answer(zeroize::Zeroizing::new("30\nrestart app-api".to_string()))
        }

        fn host_key_notice(&self, _text: &str) {}

        fn banner(&self, _text: &str) {}
    }

    /// `wait_for` that never panics while threads may still be waiting on the test: the verdict comes back for after they are joined.
    fn lined_up(condition: impl Fn() -> bool) -> bool {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while !condition() {
            if std::time::Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        true
    }

    /// A lead whose own connection was cancelled on the way leaves the connections waiting on it the refusal (they can request a grant
    /// themselves), not the sentence about a cancellation that was not theirs.
    #[test]
    fn a_cancelled_lead_leaves_the_waiting_connection_the_refusal() {
        let world = world(FakeEngine::new(), pinned_password_web()).with_saved_password();
        let directory = Preparing::needing(&world.directory, need(), vec![Err(DirectoryError::Failed("The connection was cancelled.".into()))]);
        let lead_cancel = CancelToken::default();
        let leaving = HeldLeaving { released: (Mutex::new(false), Condvar::new()), cancel: lead_cancel.clone() };
        let (lead, waiter, lined) = std::thread::scope(|scope| {
            let lead = scope.spawn(|| {
                let connector = Connector { engine: &world.engine, directory: &directory, keys: &world.keys, keychain: &world.keychain, confirmer: &world.confirmer, grants: &world.grants };
                connector.connect(&web(), &leaving, &lead_cancel)
            });
            let lined = lined_up(|| world.grants.waiting() == 0 && leaving.released.0.lock().map(|go| !*go).unwrap_or(false) && locked(&directory.prepared).len() == 1);
            let waiter = scope.spawn(|| world.connect_through(&directory, &web(), &world.owner));
            let lined = lined && lined_up(|| world.grants.waiting() == 1);
            *locked(&leaving.released.0) = true;
            leaving.released.1.notify_all();
            (lead.join().unwrap(), waiter.join().unwrap(), lined)
        });
        assert!(lined, "the lead asked first, then the waiter lined up behind it");
        assert_eq!(lead.err(), Some(failure(CANCELLED, "The connection was cancelled.")));
        assert_eq!(waiter.err(), Some(failure(kinds::AUTH, &need().refusal_sentence())));
        assert!(world.owner.asked().is_empty(), "the waiter asked nothing");
    }

    /// The person at the terminal who answers the grant question with `reply` once the test lets them (`release`); with `leaving`, the
    /// lead's own connection is cancelled as they answer (its client went away).
    struct Declining {
        reply: Mutex<Option<Reply>>,
        asking: std::sync::atomic::AtomicBool,
        released: (Mutex<bool>, Condvar),
        leaving: Option<CancelToken>,
    }

    impl Owner for Declining {
        fn ask(&self, _kind: QuestionKind, _text: &str, _echo: bool, _deadline: Option<std::time::Instant>) -> Reply {
            self.asking.store(true, std::sync::atomic::Ordering::SeqCst);
            let mut go = locked(&self.released.0);
            while !*go {
                go = self.released.1.wait(go).unwrap();
            }
            drop(go);
            if let Some(cancel) = &self.leaving {
                cancel.cancel();
            }
            locked(&self.reply).take().unwrap_or(Reply::Gone)
        }

        fn host_key_notice(&self, _text: &str) {}

        fn banner(&self, _text: &str) {}
    }

    /// The person's no, or no answer, to the grant question one connection asked is told to the connections that waited on it, as
    /// their own: they share the question. A client that was gone, or a lead whose own connection went away, tells them nothing.
    #[test]
    fn a_declined_grant_question_is_told_to_the_waiting_connections() {
        let cases: [(fn() -> Reply, bool, Vec<(QuestionKind, &str)>); 4] = [
            (|| Reply::Cancelled, false, vec![(QuestionKind::Grant, "Cancelled")]),
            (|| Reply::TimedOut, false, vec![(QuestionKind::Grant, "TimedOut")]),
            (|| Reply::Gone, false, vec![]),
            (|| Reply::Cancelled, true, vec![]),
        ];
        for (reply, leaving, told) in cases {
            let world = world(FakeEngine::new(), pinned_password_web()).with_saved_password();
            let directory = Preparing::needing(&world.directory, need(), vec![]);
            let lead_cancel = CancelToken::default();
            let lead_owner = Declining {
                reply: Mutex::new(Some(reply())),
                asking: Default::default(),
                released: (Mutex::new(false), Condvar::new()),
                leaving: leaving.then(|| lead_cancel.clone()),
            };
            let waiter_owner = FakeOwner::default();
            let (waiter, lined) = std::thread::scope(|scope| {
                let lead = scope.spawn(|| {
                    let connector = Connector { engine: &world.engine, directory: &directory, keys: &world.keys, keychain: &world.keychain, confirmer: &world.confirmer, grants: &world.grants };
                    connector.connect(&web(), &lead_owner, &lead_cancel)
                });
                let asking = lined_up(|| lead_owner.asking.load(std::sync::atomic::Ordering::SeqCst));
                let waiter = scope.spawn(|| world.connect_through(&directory, &web(), &waiter_owner));
                let lined = asking && lined_up(|| world.grants.waiting() == 1);
                *locked(&lead_owner.released.0) = true;
                lead_owner.released.1.notify_all();
                let _ = lead.join().unwrap();
                (waiter.join().unwrap(), lined)
            });
            assert!(lined, "the lead asked, then the waiter lined up behind it (leaving: {leaving})");
            assert_eq!(waiter.err(), Some(failure(kinds::AUTH, &need().refusal_sentence())), "leaving: {leaving}");
            assert!(waiter_owner.asked().is_empty(), "the waiter asked nothing");
            assert_eq!(locked(&waiter_owner.told).clone(), told, "leaving: {leaving}");
        }
    }

    /// IAP can take about 1½ minutes to see a grant given moments ago: a 4033 then is tried again every few seconds,
    /// after one word to the terminal, until the tunnel opens.
    #[test]
    fn a_4033_within_the_grace_is_retried_until_the_tunnel_opens() {
        let world = world(FakeEngine::new().failing_times(2, refused(4033)), pinned_password_web()).with_saved_password();
        let directory = Preparing::answering(&world.directory, Ok(Prepared { recent_grant: true, granted_at: Some(SystemTime::now()) }));
        let grace = Grace { span: Duration::from_secs(10), step: Duration::from_millis(5) };
        world.connect_with_grace(&directory, &web(), &world.owner, grace).expect("connects once IAP sees the grant");
        assert_eq!(world.engine.attempts(), 3, "two refusals, then the tunnel");
        assert_eq!(locked(&world.owner.notices).as_slice(), [IAP_WAITING], "said once");
    }

    #[test]
    fn the_grace_runs_out_with_the_note() {
        let note = "frank@example.com is not authorized to tunnel to jumpbox through IAP; the grant became active moments ago, and IAP can take about 1½ minutes to see it.";
        // No grace at all: the first refusal is the end, and nothing is said about retrying.
        let world = world(FakeEngine::new().failing_times(5, refused(4033)), pinned_password_web()).with_saved_password();
        let directory = Preparing::answering(&world.directory, Ok(Prepared { recent_grant: true, granted_at: Some(SystemTime::now()) }));
        let error = world.connect_with_grace(&directory, &web(), &world.owner, Grace { span: Duration::ZERO, step: Duration::from_millis(1) }).err().expect("fails");
        assert_eq!(error, failure(kinds::CONNECT, note));
        assert_eq!(world.engine.attempts(), 1);
        assert!(locked(&world.owner.notices).is_empty());
        // A short grace: tried again while it lasts, then the same note.
        let world = self::world(FakeEngine::new().failing_times(1000, refused(4033)), pinned_password_web()).with_saved_password();
        let directory = Preparing::answering(&world.directory, Ok(Prepared { recent_grant: true, granted_at: Some(SystemTime::now()) }));
        let error = world.connect_with_grace(&directory, &web(), &world.owner, Grace { span: Duration::from_millis(60), step: Duration::from_millis(5) }).err().expect("fails");
        assert_eq!(error, failure(kinds::CONNECT, note));
        assert!(world.engine.attempts() > 1 && world.engine.attempts() <= 1 + 60 / 5 + 1, "{}", world.engine.attempts());
        assert_eq!(locked(&world.owner.notices).as_slice(), [IAP_WAITING]);
        // A grant with no time of its own (an ACTIVE grant PAM did not date) gets the note at once, as before.
        let world = self::world(FakeEngine::new().failing_times(5, refused(4033)), pinned_password_web()).with_saved_password();
        let directory = Preparing::answering(&world.directory, Ok(Prepared { recent_grant: true, granted_at: None }));
        assert_eq!(world.connect_with_grace(&directory, &web(), &world.owner, Grace::default()).err(), Some(failure(kinds::CONNECT, note)));
        assert_eq!(world.engine.attempts(), 1);
    }

    #[test]
    fn a_time_of_day_is_two_digits_each() {
        let text = local_hhmm(SystemTime::now());
        assert_eq!(text.len(), 5, "{text}");
        assert_eq!(text.as_bytes()[2], b':');
        let (hours, minutes) = text.split_once(':').unwrap();
        assert!(hours.parse::<u8>().is_ok_and(|h| h < 24) && minutes.parse::<u8>().is_ok_and(|m| m < 60), "{text}");
    }

    #[test]
    fn the_connector_prepares_the_target_before_unlocking_it() {
        let world = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", default_server_key())).with_saved_password();
        let directory = Preparing::answering(&world.directory, Ok(Prepared::default()));
        let connected = world.connect_through(&directory, &web(), &world.owner).expect("connects");
        let prepared = locked(&directory.prepared);
        assert_eq!(prepared.len(), 1, "prepared once, before the connect");
        assert_eq!(prepared[0], connected.target);
    }

    #[test]
    fn a_denied_preparation_is_an_auth_failure_and_nothing_connects() {
        let world = world(FakeEngine::new(), FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", default_server_key())).with_saved_password();
        let sentence = "No active Privileged Access Manager grant for prod-operate on acme-prod-123456. Request one and connect again.";
        let directory = Preparing::answering(&world.directory, Err(DirectoryError::Denied(sentence.into())));
        let error = world.connect_through(&directory, &web(), &world.owner).err().expect("the connect fails");
        assert_eq!(error, failure(kinds::AUTH, sentence));
        assert_eq!(world.engine.attempts(), 0, "nothing was connected");
        assert!(world.owner.asked().is_empty(), "nobody was asked for anything");
    }

    /// The grant a route needs can be asked for before anything connects: the person is asked what a connection would ask them, the
    /// grant is requested and told to the terminal, the route is checked again, and no session is opened.
    #[test]
    fn request_route_grant_asks_once_when_the_route_needs_a_grant() {
        let world = world(FakeEngine::new(), pinned_password_web()).typing(&["45\nrestart app-api after the deploy"]);
        let directory = Preparing::needing(&world.directory, need(), vec![]);
        world.request_route_grant_through(&directory, &web(), &world.owner).expect("the grant is active once it was requested");
        let asked = world.owner.asked();
        assert_eq!(asked.len(), 1, "asked once");
        assert_eq!(asked[0].kind, QuestionKind::Grant);
        let prompt = GrantPrompt::from_text(&asked[0].text).expect("the question carries the prompt");
        assert_eq!((prompt.project.as_str(), prompt.entitlement.as_str(), prompt.minutes, prompt.justification.as_deref()), ("acme-prod-123456", "prod-operate", 30, Some("restart app-api")));
        assert_eq!(directory.requested(), [("restart app-api after the deploy".to_string(), 45 * 60)], "requested once, as the person answered");
        let notices = locked(&world.owner.notices).clone();
        assert!(notices.len() == 1 && notices[0].starts_with("Requested a 45-minute prod-operate grant on acme-prod-123456; active until "), "{notices:?}");
        assert_eq!(locked(&directory.prepared).len(), 2, "checked again once the grant is active");
        assert_eq!(world.engine.attempts(), 0, "nothing was connected");
    }

    /// A route that asks for no grant, and one whose grant is held (one given moments ago too), leave nothing to ask for.
    #[test]
    fn request_route_grant_is_quiet_when_no_grant_is_needed() {
        for prepared in [Prepared::default(), Prepared { recent_grant: true, granted_at: Some(SystemTime::now()) }] {
            let world = world(FakeEngine::new(), pinned_password_web());
            let directory = Preparing::answering(&world.directory, Ok(prepared));
            world.request_route_grant_through(&directory, &web(), &world.owner).expect("there is nothing to get");
            assert!(world.owner.asked().is_empty(), "nobody was asked");
            assert!(locked(&world.owner.notices).is_empty(), "nothing was said");
            assert!(directory.requested().is_empty(), "nothing was requested");
            assert_eq!(locked(&directory.prepared).len(), 1, "the route was checked once");
            assert_eq!(world.engine.attempts(), 0, "nothing was connected");
        }
    }

    /// The person's no, or no answer, ends it with the refusal that names the gcloud command and requests nothing; a request Google
    /// refuses ends with its sentence, as for a connection.
    #[test]
    fn request_route_grant_fails_as_a_connection_does_when_the_grant_is_not_given() {
        for reply in [Reply::Cancelled, Reply::TimedOut] {
            let world = world(FakeEngine::new(), pinned_password_web());
            let owner = FakeOwner::answering(vec![reply]);
            let directory = Preparing::needing(&world.directory, need(), vec![]);
            assert_eq!(world.request_route_grant_through(&directory, &web(), &owner).err(), Some(failure(kinds::AUTH, &need().refusal_sentence())));
            assert!(directory.requested().is_empty(), "nothing was requested");
        }
        let world = world(FakeEngine::new(), pinned_password_web()).typing(&["30\nrestart app-api"]);
        let sentence = "The prod-operate grant did not become active (state: DENIED).";
        let directory = Preparing::needing(&world.directory, need(), vec![Err(DirectoryError::Denied(sentence.into()))]);
        assert_eq!(world.request_route_grant_through(&directory, &web(), &world.owner).err(), Some(failure(kinds::AUTH, sentence)));
        assert!(locked(&world.owner.notices).is_empty(), "nothing to tell: no grant was had");
    }

    #[test]
    fn request_route_grant_for_a_host_that_is_not_saved_fails_with_the_directorys_sentence() {
        let world = world(FakeEngine::new(), pinned_password_web());
        let error = world.request_route_grant_through(&world.directory, &HostQuery::Id("id-gone".into()), &world.owner).err().expect("fails");
        assert_eq!(error, failure(kinds::HOST, "No saved host has the id id-gone."));
        assert!(world.owner.asked().is_empty(), "nobody was asked");
    }

    #[test]
    fn request_route_grant_does_nothing_once_cancelled() {
        let world = world(FakeEngine::new(), pinned_password_web());
        let directory = Preparing::needing(&world.directory, need(), vec![]);
        world.cancel.cancel();
        assert_eq!(world.request_route_grant_through(&directory, &web(), &world.owner).err(), Some(failure(CANCELLED, "The connection was cancelled.")));
        assert!(locked(&directory.prepared).is_empty(), "the route was not even checked");
        assert!(world.owner.asked().is_empty(), "nobody was asked");
    }

    /// The request goes through the gates a connection does, so a request and a connection that need the same grant ask the person once.
    #[test]
    fn a_route_grant_request_and_a_connection_needing_the_same_grant_ask_once() {
        let world = world(FakeEngine::new(), pinned_password_web()).with_saved_password();
        let directory = Preparing::needing(&world.directory, need(), vec![]);
        let owner = Held::answering(vec![Reply::Answer(zeroize::Zeroizing::new("30\nrestart app-api".to_string()))]);
        let (connection, request, lined) = std::thread::scope(|scope| {
            let connection = scope.spawn(|| world.connect_through(&directory, &web(), &owner));
            let request = scope.spawn(|| world.request_route_grant_through(&directory, &web(), &owner));
            let lined = lined_up(|| world.grants.waiting() == 1);
            owner.release();
            (connection.join().unwrap(), request.join().unwrap(), lined)
        });
        assert!(lined, "the second lined up behind the question");
        assert!(connection.is_ok() && request.is_ok(), "{:?} / {:?}", connection.err(), request.err());
        assert_eq!(owner.inner.asked().len(), 1, "one question for both");
        assert_eq!(directory.requested().len(), 1, "one request for both");
        assert_eq!(world.engine.attempts(), 1, "only the connection connected");
    }

    /// A PAM grant given moments ago passes the check, but IAP can take about 1½ minutes to see it and refuses with
    /// 4033 meanwhile. The refusal then says why, so the person waits instead of doubting their grant. Any other refusal, and a 4033
    /// after an older grant, stand as the engine said them.
    #[test]
    fn a_tunnel_refused_right_after_a_grant_says_iap_may_not_see_it_yet() {
        let fails_with = |error: ConnectError, prepared: Prepared| {
            let world = world(FakeEngine::new().failing_with(error), FakeDirectory::new().with_host("web", AuthMethod::Password).with_pin("web", default_server_key())).with_saved_password();
            let directory = Preparing::answering(&world.directory, Ok(prepared));
            world.connect_through(&directory, &web(), &world.owner).err().expect("the connect fails")
        };
        let bare = "frank@example.com is not authorized to tunnel to jumpbox through IAP.";
        // One sentence, as every failure text is.
        assert_eq!(
            fails_with(refused(4033), Prepared { recent_grant: true, ..Default::default() }),
            failure(kinds::CONNECT, "frank@example.com is not authorized to tunnel to jumpbox through IAP; the grant became active moments ago, and IAP can take about 1½ minutes to see it.")
        );
        assert_eq!(fails_with(refused(4033), Prepared { recent_grant: false, ..Default::default() }), failure(kinds::CONNECT, bare));
        assert_eq!(fails_with(refused(4003), Prepared { recent_grant: true, ..Default::default() }), failure(kinds::CONNECT, bare));
    }
}
