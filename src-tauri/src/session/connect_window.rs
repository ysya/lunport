//! The question a terminal outside the app waits on before its session connects: the broker's session thread asks
//! (`ConnectHub::ask` blocks it), Lunport's window shows the question, and the person's answer comes back through `resolve`. It is
//! answered only there, never in the terminal that asks: whoever runs the command controls that terminal. Modelled on the host key
//! window's hub.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::connect::CancelToken;
use crate::error::AppError;

/// How long a question waits for the person.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(120);

/// What a terminal outside the app asks to open, as the window shows it. The strings come from the person's library and from the names
/// of the programs that ask: the window shows them with their hidden characters revealed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectRequest {
    pub id: String,
    pub alias: String,
    pub user: String,
    pub hostname: String,
    pub port: u16,
    /// The jump hosts in front of the host, in the order they are connected.
    pub route: Vec<String>,
    /// The programs the command came through, the outermost first; empty when they could not be read.
    pub requested_by: Vec<String>,
    /// Whether the answer may cover the terminal's later connections.
    pub can_remember: bool,
}

/// The person's answer. Closing the window is `Deny`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectAnswer {
    #[default]
    Deny,
    /// This connection.
    Once,
    /// This connection and the later ones of the same terminal.
    Terminal,
}

/// Told when the waiting questions change: opens, updates or closes the window. Called one at a time, each time with the latest list.
pub trait ConnectSurface: Send + Sync {
    fn changed(&self, pending: &[ConnectRequest]);
}

struct Waiting {
    request: ConnectRequest,
    answer: mpsc::SyncSender<ConnectAnswer>,
    answered: bool,
}

/// The questions waiting for the person, in the order they came.
#[derive(Default)]
pub struct ConnectHub {
    pending: Mutex<Vec<Waiting>>,
    /// Orders the notifications to the surface, so that it is told last what is pending last. Never held together with `pending` the
    /// other way round.
    notify: Mutex<()>,
    next_id: AtomicU64,
}

/// Takes the question off the list when `ask` leaves, however it leaves.
struct Leaving<'a> {
    hub: &'a ConnectHub,
    id: &'a str,
}

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        self.hub.forget(self.id);
    }
}

impl ConnectHub {
    /// Asks and waits for the answer, at most `timeout`, and gives up early when `cancel` is set (the client went away, the app
    /// quits). `None` when nobody answered. Blocks: call it from the broker's session thread.
    pub fn ask(&self, surface: &dyn ConnectSurface, mut request: ConnectRequest, timeout: Duration, cancel: &CancelToken) -> Option<ConnectAnswer> {
        if cancel.is_cancelled() {
            return None;
        }
        let id = format!("connect-{}", self.next_id.fetch_add(1, Ordering::Relaxed) + 1);
        request.id = id.clone();
        let (answer, answered) = mpsc::sync_channel(1);
        self.pending.lock().unwrap_or_else(PoisonError::into_inner).push(Waiting { request, answer, answered: false });
        let _leave = Leaving { hub: self, id: &id };
        self.publish(surface);
        let deadline = Instant::now() + timeout;
        let mut reply = None;
        while reply.is_none() && !cancel.is_cancelled() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match answered.recv_timeout(left.min(Duration::from_millis(100))) {
                Ok(answer) => reply = Some(answer),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        // No longer waiting: off the list first (a later `resolve` finds nothing), then one more look, so an answer that `resolve`
        // reported as taken still counts.
        self.forget(&id);
        if reply.is_none() {
            reply = answered.try_recv().ok();
        }
        self.publish(surface);
        reply
    }

    fn forget(&self, id: &str) {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner).retain(|waiting| waiting.request.id != id);
    }

    fn publish(&self, surface: &dyn ConnectSurface) {
        let _order = self.notify.lock().unwrap_or_else(PoisonError::into_inner);
        let snapshot = self.pending();
        surface.changed(&snapshot);
    }

    /// Answers a waiting question. One that does not exist, was answered or gave up is not found.
    pub fn resolve(&self, id: &str, answer: ConnectAnswer) -> Result<(), AppError> {
        let gone = || AppError::NotFound("that question was already answered or has expired".to_string());
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let waiting = pending.iter_mut().find(|waiting| waiting.request.id == id && !waiting.answered).ok_or_else(gone)?;
        waiting.answered = true;
        waiting.answer.try_send(answer).map_err(|_| gone())
    }

    /// The questions still waiting for an answer, oldest first.
    pub fn pending(&self) -> Vec<ConnectRequest> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner).iter().filter(|waiting| !waiting.answered).map(|waiting| waiting.request.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// A surface that keeps what it was last told.
    #[derive(Default)]
    struct Seen(Mutex<Vec<ConnectRequest>>);
    impl ConnectSurface for Seen {
        fn changed(&self, pending: &[ConnectRequest]) {
            *self.0.lock().unwrap() = pending.to_vec();
        }
    }
    impl Seen {
        fn waiting(&self) -> Vec<ConnectRequest> {
            self.0.lock().unwrap().clone()
        }
    }

    fn web() -> ConnectRequest {
        ConnectRequest { alias: "web-1".into(), user: "frank".into(), hostname: "web-1.example.com".into(), port: 22, ..Default::default() }
    }

    /// Asks on another thread; the answer the asker got comes back through the handle.
    fn asking(hub: &Arc<ConnectHub>, seen: &Arc<Seen>, timeout: Duration, cancel: &CancelToken) -> std::thread::JoinHandle<Option<ConnectAnswer>> {
        let (hub, seen, cancel) = (Arc::clone(hub), Arc::clone(seen), cancel.clone());
        std::thread::spawn(move || hub.ask(seen.as_ref(), web(), timeout, &cancel))
    }

    fn shown(seen: &Seen) -> ConnectRequest {
        crate::ssh::testing::eventually("the question to be shown", 5, || !seen.waiting().is_empty());
        seen.waiting().remove(0)
    }

    #[test]
    fn an_answer_reaches_the_asker_and_the_question_leaves_the_list() {
        let (hub, seen) = (Arc::new(ConnectHub::default()), Arc::new(Seen::default()));
        let asker = asking(&hub, &seen, Duration::from_secs(30), &CancelToken::default());
        let question = shown(&seen);
        assert_eq!((question.id.as_str(), question.alias.as_str()), ("connect-1", "web-1"));
        assert_eq!(hub.pending(), vec![question.clone()]);
        hub.resolve(&question.id, ConnectAnswer::Terminal).unwrap();
        assert_eq!(asker.join().unwrap(), Some(ConnectAnswer::Terminal));
        assert!(hub.pending().is_empty() && seen.waiting().is_empty(), "the window is told the list is empty");
    }

    #[test]
    fn a_question_nobody_answers_ends_at_its_timeout() {
        let (hub, seen) = (Arc::new(ConnectHub::default()), Arc::new(Seen::default()));
        let started = Instant::now();
        assert_eq!(hub.ask(seen.as_ref(), web(), Duration::from_millis(150), &CancelToken::default()), None);
        assert!(started.elapsed() >= Duration::from_millis(150));
        assert!(hub.pending().is_empty() && seen.waiting().is_empty());
    }

    #[test]
    fn a_client_that_goes_away_withdraws_its_question() {
        let (hub, seen) = (Arc::new(ConnectHub::default()), Arc::new(Seen::default()));
        let cancel = CancelToken::default();
        let asker = asking(&hub, &seen, Duration::from_secs(30), &cancel);
        let question = shown(&seen);
        cancel.cancel();
        assert_eq!(asker.join().unwrap(), None);
        assert!(seen.waiting().is_empty());
        assert!(hub.resolve(&question.id, ConnectAnswer::Once).is_err(), "nothing is left to answer");
        let gone = CancelToken::default();
        gone.cancel();
        assert_eq!(hub.ask(seen.as_ref(), web(), Duration::from_secs(30), &gone), None, "a question withdrawn before it is asked is not asked");
    }

    #[test]
    fn a_question_is_answered_once() {
        let (hub, seen) = (Arc::new(ConnectHub::default()), Arc::new(Seen::default()));
        let asker = asking(&hub, &seen, Duration::from_secs(30), &CancelToken::default());
        let question = shown(&seen);
        hub.resolve(&question.id, ConnectAnswer::Deny).unwrap();
        assert!(hub.resolve(&question.id, ConnectAnswer::Terminal).is_err());
        assert_eq!(asker.join().unwrap(), Some(ConnectAnswer::Deny));
        assert!(hub.resolve("connect-9", ConnectAnswer::Once).is_err());
    }
}
