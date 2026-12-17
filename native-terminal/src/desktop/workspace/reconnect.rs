//! Automatic reconnection of an SSH shell whose connection dropped, in the same tab and terminal.
use crate::i18n::message;
use super::*;
use std::time::{Duration, Instant};

/// How long the first automatic attempts wait before they start.
const RETRY_DELAYS: [Duration; 5] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(20),
    Duration::from_secs(30),
];
/// How long every later attempt waits, until a shell opens or the person stops them.
const LATER: Duration = Duration::from_secs(60);
/// After a connection that stayed open this long the waits start over.
const STABLE_CONNECTION: Duration = Duration::from_secs(10);
const STOPPED: &str = "Disconnected";

/// What a shell tab remembers from one connection to the next.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Recovery {
    retries: usize,
    /// An automatic attempt is waiting or under way and has not opened a shell yet.
    recovering: bool,
    opened: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// Wait, then make the attempt with this number.
    Retry(usize, Duration),
    /// The terminal stays ended until the person reconnects.
    Stay,
}

impl Recovery {
    pub(crate) fn opened(&mut self, now: Instant) {
        self.opened = Some(now);
        self.recovering = false;
    }

    /// The connection ended at `now`. Only a connection that had opened, or an automatic attempt to
    /// replace one, is retried: a first connection that fails waits for the person.
    pub(crate) fn ended(&mut self, retryable: bool, automatic: bool, now: Instant) -> Next {
        let opened = self.opened.take();
        if opened.is_some_and(|at| now.duration_since(at) >= STABLE_CONNECTION) {
            self.retries = 0;
        }
        let recovering = std::mem::take(&mut self.recovering);
        if !retryable || !automatic || (opened.is_none() && !recovering) {
            return Next::Stay;
        }
        let delay = RETRY_DELAYS.get(self.retries).copied().unwrap_or(LATER);
        self.retries += 1;
        self.recovering = true;
        Next::Retry(self.retries, delay)
    }

    /// The network came back, or the computer woke up: the attempt that starts now counts as the first.
    pub(crate) fn renew(&mut self) {
        self.retries = 1;
    }

    pub(crate) fn retrying(&self) -> bool {
        self.recovering
    }

    pub(crate) fn reconnecting(&self) -> String {
        message("Reconnecting… (attempt {0})", &[&self.retries])
    }

    /// The person asked for a connection, so the attempts start over.
    fn manual(&mut self) {
        *self = Self::default();
    }

    /// The person stopped the pending attempt. A later drop continues the count.
    pub(crate) fn stop(&mut self) {
        self.recovering = false;
    }
}

pub(crate) fn waiting(attempt: usize) -> String {
    message("Waiting to reconnect (attempt {0})", &[&attempt])
}

/// Waits for `delay` before an automatic attempt, or until the computer wakes up or its network comes back or changes. Returns
/// whether that is what ended the wait.
pub(crate) async fn wait(delay: Duration, executor: &gpui::BackgroundExecutor) -> bool {
    let until = Instant::now() + delay;
    let mut network = crate::network::Watch::start();
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let step = left.min(crate::network::LOOK_EVERY);
        executor.timer(step).await;
        if network.changed(step) {
            return true;
        }
    }
}

impl Shell {
    /// Whether this terminal connects again by itself when its connection drops.
    pub(super) fn reconnects(&self, cx: &App) -> bool {
        self.reconnects
            .unwrap_or_else(|| crate::settings::auto_reconnect(cx))
    }

    /// Whether an automatic attempt is waiting for its turn.
    pub(super) fn waiting(&self) -> bool {
        self.retry.is_some()
    }

    /// The number of the automatic attempt that is waiting.
    pub(super) fn attempt_number(&self) -> usize {
        self.recovery.retries
    }

    /// Shows the first automatic attempt waiting for its turn, a turn that never comes.
    #[cfg(all(debug_assertions, feature = "owned-core"))]
    pub(super) fn preview_waiting(&mut self, cx: &mut Context<Workspace>) {
        self.ended = true;
        self.failed = true;
        self.port.ready.set(false);
        self.view.update(cx, |view, cx| view.offer_reconnect(cx));
        self.recovery = Recovery { retries: 1, recovering: true, opened: None };
        self.status = waiting(1);
        self.retry = Some(cx.spawn(async |_, _| std::future::pending::<()>().await));
    }

    /// Follows the end of this shell's connection: schedules the next automatic attempt, or leaves the
    /// terminal ended with the reason on screen.
    pub(super) fn after_end(
        &mut self,
        id: usize,
        retryable: bool,
        window: gpui::AnyWindowHandle,
        cx: &mut Context<Workspace>,
    ) {
        let automatic = self.reconnects(cx);
        match self.recovery.ended(retryable, automatic, Instant::now()) {
            Next::Stay => {}
            Next::Retry(number, delay) => {
                self.status = waiting(number);
                let attempt = self.attempt;
                self.retry = Some(cx.spawn(async move |workspace, cx| {
                    let renewed = wait(delay, cx.background_executor()).await;
                    let _ = window.update(cx, |_, window, cx| {
                        let _ = workspace
                            .update(cx, |this, cx| this.retry_shell(id, attempt, renewed, window, cx));
                    });
                }));
            }
        }
    }
}

impl Workspace {
    fn shell_mut(&mut self, id: usize) -> Option<&mut Shell> {
        match &mut self.tabs.iter_mut().find(|tab| tab.id == id)?.content {
            Content::Shell(shell) => Some(shell),
            _ => None,
        }
    }

    /// Replaces an ended shell's connection, keeping its tab, terminal and earlier output. A person's
    /// request also moves the keyboard to the terminal; an automatic attempt leaves it where it is.
    pub(super) fn restart_shell(
        &mut self,
        id: usize,
        automatic: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(shell) = self.shell(id).filter(|shell| shell.ended) else {
            return;
        };
        let host = shell.host_id.clone();
        let view = shell.view.clone();
        let attempt = shell.attempt + 1;
        let reconnects = shell.reconnects;
        let mut recovery = shell.recovery;
        if !automatic {
            recovery.manual();
        }
        // Starting a connection replaces the workspace notice, which an attempt nobody asked for leaves alone.
        let notice = automatic.then(|| self.notice.clone());
        let started = self.start_shell(id, &host, attempt, Some(view), window, cx);
        let failure = match notice {
            Some(earlier) => std::mem::replace(&mut self.notice, earlier),
            None => None,
        };
        match started {
            Some(mut shell) => {
                if automatic {
                    shell.status = recovery.reconnecting();
                }
                shell.recovery = recovery;
                shell.reconnects = reconnects;
                let tab = self.tabs.iter_mut().find(|tab| tab.id == id).unwrap();
                tab.content = Content::Shell(shell);
                if !automatic {
                    self.focus_tab(id, window, cx);
                }
            }
            // It reports its failure in its own terminal instead.
            None if automatic => {
                if let Some(shell) = self.shell_mut(id) {
                    shell.recovery.stop();
                    shell.status = failure.unwrap_or_else(|| STOPPED.into());
                }
            }
            None => {}
        }
        cx.notify();
    }

    /// The wait before an automatic attempt is over, because the network is `renewed` or the time is up.
    /// Nothing happens when the tab closed, the person reconnected or stopped the attempt meanwhile, or
    /// turned automatic reconnection off.
    fn retry_shell(
        &mut self,
        id: usize,
        attempt: u64,
        renewed: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let reconnects = self.shell(id).is_some_and(|shell| shell.reconnects(cx));
        let Some(shell) = self
            .shell_mut(id)
            .filter(|shell| shell.ended && shell.attempt == attempt && shell.waiting())
        else {
            return;
        };
        if !reconnects {
            self.stop_retrying(id, cx);
            return;
        }
        shell.retry = None;
        if renewed {
            shell.recovery.renew();
        }
        self.restart_shell(id, true, window, cx);
    }

    /// Automatically reconnect, set for this terminal only, as its options menu does. Turning it off
    /// stops an attempt that is waiting.
    pub(super) fn set_reconnects(&mut self, id: usize, on: bool, cx: &mut Context<Self>) {
        if let Some(shell) = self.shell_mut(id) {
            shell.reconnects = Some(on);
        }
        if !on {
            self.stop_retrying(id, cx);
        }
        cx.notify();
    }

    /// Ends this terminal's connection, or the attempt waiting to replace it, and leaves the tab ended
    /// until the person reconnects.
    pub(super) fn disconnect_shell(&mut self, id: usize, cx: &mut Context<Self>) {
        let Some(shell) = self.shell(id) else {
            return;
        };
        if shell.waiting() {
            self.stop_retrying(id, cx);
            return;
        }
        if shell.ended {
            return;
        }
        let attempt = shell.attempt;
        self.receive(id, attempt, Event::Ended(STOPPED.into()), cx);
        // The person ended it: nothing failed.
        if let Some(shell) = self.shell_mut(id) {
            shell.failed = false;
        }
        cx.notify();
    }

    /// Disconnect session from the options menu. A running session ends after the person agrees, when "Confirm before closing
    /// a terminal" is on; an attempt that only waits to retry is stopped at once.
    pub(super) fn request_disconnect(&mut self, id: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(shell) = self.shell(id) else {
            return;
        };
        let live = !shell.ended && !shell.waiting();
        let Some(question) = super::shell_end_question(super::ShellEnd::Disconnect, live, crate::settings::confirm_terminal_close(cx))
        else {
            self.disconnect_shell(id, cx);
            return;
        };
        self.ask_before_ending(question, window, cx, move |this, _, cx| this.disconnect_shell(id, cx));
    }

    /// Reconnect from the options menu or the status bar. An open connection ends first, after the person agrees when
    /// "Confirm before closing a terminal" is on.
    pub(super) fn request_reconnect(&mut self, id: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(shell) = self.shell(id) else {
            return;
        };
        if shell.ended {
            self.restart_shell(id, false, window, cx);
            return;
        }
        if !shell.port.ready.get() {
            return;
        }
        let restart = move |this: &mut Self, window: &mut Window, cx: &mut Context<Self>| {
            this.disconnect_shell(id, cx);
            this.restart_shell(id, false, window, cx);
        };
        match super::shell_end_question(super::ShellEnd::Reconnect, true, crate::settings::confirm_terminal_close(cx)) {
            Some(question) => self.ask_before_ending(question, window, cx, restart),
            None if self.confirming => {}
            None => restart(self, window, cx),
        }
    }

    /// Asks `question` over the window and runs `end` when the person agrees. Nothing is asked while another question is open.
    fn ask_before_ending(
        &mut self,
        question: crate::quit::Question,
        window: &mut Window,
        cx: &mut Context<Self>,
        end: impl FnOnce(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) {
        if self.confirming {
            return;
        }
        self.confirming = true;
        let answer = window.prompt(PromptLevel::Warning, question.title, question.detail.as_deref(), &question.answers, cx);
        cx.spawn_in(window, async move |view, cx| {
            let agreed = answer.await.ok() == Some(1);
            let _ = view.update_in(cx, |this, window, cx| {
                this.confirming = false;
                if agreed {
                    end(this, window, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn stop_retrying(&mut self, id: usize, cx: &mut Context<Self>) {
        if let Some(shell) = self.shell_mut(id)
            && shell.retry.take().is_some()
        {
            shell.recovery.stop();
            shell.status = STOPPED.into();
            cx.notify();
        }
    }

    /// Turning automatic reconnection off also ends the attempts that are waiting, except in a terminal
    /// the person set to reconnect.
    pub(super) fn stop_disabled_retries(&mut self, cx: &mut Context<Self>) {
        let waiting: Vec<_> = self
            .tabs
            .iter()
            .filter(|tab| {
                matches!(&tab.content, Content::Shell(shell) if shell.waiting() && !shell.reconnects(cx))
            })
            .map(|tab| tab.id)
            .collect();
        for id in waiting {
            self.stop_retrying(id, cx);
        }
    }

    /// Drops the synthetic workspace's connection and follows the automatic attempt, its stale
    /// callbacks, a stopped attempt and the Enter key.
    pub(super) async fn smoke_reconnect(
        workspace: &gpui::WeakEntity<Self>,
        id: usize,
        entity: gpui::EntityId,
        cx: &mut gpui::AsyncWindowContext,
    ) {
        let lost = || Event::Lost("Connection reset by peer".into());
        let attempt = workspace
            .update(cx, |this, cx| {
                let attempt = this.shell(id).unwrap().attempt;
                this.receive(id, attempt, lost(), cx);
                let shell = this.shell(id).unwrap();
                assert!(shell.ended && shell.waiting());
                assert_eq!(shell.status, waiting(1));
                attempt
            })
            .unwrap();
        cx.background_executor()
            .timer(RETRY_DELAYS[0] + Duration::from_millis(500))
            .await;
        cx.update(|window, cx| {
            workspace.update(cx, |this, cx| {
                let shell = this.shell(id).unwrap();
                assert_eq!(shell.attempt, attempt + 1);
                assert_eq!(shell.view.entity_id(), entity);
                assert!(!shell.ended && !shell.waiting());
                assert_eq!(shell.status, "Reconnecting… (attempt 1)");
                assert!(shell.view.read(cx).is_focused(window));
                this.receive(id, attempt, lost(), cx);
                assert!(!this.shell(id).unwrap().ended);
                this.receive(id, attempt + 1, lost(), cx);
                assert_eq!(this.shell(id).unwrap().status, waiting(2));
                this.stop_retrying(id, cx);
                let shell = this.shell(id).unwrap();
                assert!(shell.ended && !shell.waiting());
                assert_eq!(shell.status, STOPPED);
            })
        })
        .unwrap()
        .unwrap();
        smoke::press("enter", cx).await;
        workspace
            .update(cx, |this, cx| {
                assert_eq!(this.shell(id).unwrap().attempt, attempt + 2);
                this.receive(id, attempt + 2, Event::Opened, cx);
                for (link, phase) in [
                    (crate::link::Link { round_trip_ms: None, silent_secs: 6 }, terminal_chrome::Phase::Silent),
                    (crate::link::Link { round_trip_ms: Some(38), silent_secs: 0 }, terminal_chrome::Phase::Open),
                ] {
                    this.receive(id, attempt + 2, Event::Link(link), cx);
                    let shell = this.shell(id).unwrap();
                    assert!(shell.phase() == phase && !shell.ended);
                }
                this.receive(id, attempt + 2, Event::Status("Terminal input is busy or closed".into()), cx);
                let shell = this.shell(id).unwrap();
                assert_eq!((shell.status.as_str(), shell.health.label().as_str()), ("Connected", "Terminal input is busy or closed"));
                this.receive(
                    id,
                    attempt + 2,
                    Event::Ended("Shell exited with code 0".into()),
                    cx,
                );
                let shell = this.shell(id).unwrap();
                assert!(shell.ended && !shell.waiting());
                assert_eq!(shell.status, "Shell exited with code 0");
            })
            .unwrap();
        smoke::press("enter", cx).await;
        cx.update(|window, cx| {
            workspace.update(cx, |this, cx| {
                let shell = this.shell(id).unwrap();
                assert_eq!(shell.attempt, attempt + 3);
                assert_eq!(shell.view.entity_id(), entity);
                assert!(shell.view.read(cx).is_focused(window));
                this.receive(id, attempt + 3, Event::Opened, cx);
                assert!(this.shell(id).unwrap().port.ready.get());
            })
        })
        .unwrap()
        .unwrap();
        println!(
            "Verified automatic SSH reconnect after a dropped connection, its stale callbacks, a stopped attempt and Enter."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(60);

    fn lost(recovery: &mut Recovery, now: Instant) -> Next {
        recovery.ended(true, true, now)
    }

    #[test]
    fn a_dropped_connection_is_retried_with_longer_waits_until_a_shell_opens() {
        let now = Instant::now();
        let mut recovery = Recovery::default();
        recovery.opened(now);
        for (index, seconds) in [2, 5, 10, 20, 30, 60, 60, 60].into_iter().enumerate() {
            assert_eq!(
                lost(&mut recovery, now),
                Next::Retry(index + 1, Duration::from_secs(seconds))
            );
        }
        assert!(recovery.retrying());
        assert_eq!(waiting(8), "Waiting to reconnect (attempt 8)");
        assert_eq!(recovery.reconnecting(), "Reconnecting… (attempt 8)");
    }

    #[test]
    fn a_network_that_came_back_starts_the_waits_over() {
        let now = Instant::now();
        let mut recovery = Recovery::default();
        recovery.opened(now);
        for _ in 0..7 {
            lost(&mut recovery, now);
        }
        recovery.renew();
        assert!(recovery.retrying());
        assert_eq!(recovery.reconnecting(), "Reconnecting… (attempt 1)");
        assert_eq!(lost(&mut recovery, now), Next::Retry(2, RETRY_DELAYS[1]));
    }

    #[test]
    fn a_first_connection_and_endings_no_attempt_can_change_wait_for_the_person() {
        let now = Instant::now();
        let mut first = Recovery::default();
        assert_eq!(lost(&mut first, now), Next::Stay);

        let mut refused = Recovery::default();
        refused.opened(now);
        assert_eq!(lost(&mut refused, now), Next::Retry(1, RETRY_DELAYS[0]));
        assert_eq!(refused.ended(false, true, now), Next::Stay);
        assert_eq!(lost(&mut refused, now), Next::Stay);

        let mut exited = Recovery::default();
        exited.opened(now);
        assert_eq!(exited.ended(false, true, now + LONG), Next::Stay);

        let mut disabled = Recovery::default();
        disabled.opened(now);
        assert_eq!(disabled.ended(true, false, now), Next::Stay);
    }

    #[test]
    fn attempts_return_after_a_stable_connection_or_a_manual_reconnect_only() {
        let now = Instant::now();
        let mut recovery = Recovery::default();
        recovery.opened(now);
        assert_eq!(lost(&mut recovery, now), Next::Retry(1, RETRY_DELAYS[0]));
        recovery.opened(now);
        let brief = now + STABLE_CONNECTION - Duration::from_millis(1);
        assert_eq!(lost(&mut recovery, brief), Next::Retry(2, RETRY_DELAYS[1]));
        recovery.opened(now);
        assert_eq!(
            lost(&mut recovery, now + STABLE_CONNECTION),
            Next::Retry(1, RETRY_DELAYS[0])
        );

        recovery.stop();
        assert_eq!(lost(&mut recovery, now), Next::Stay);
        recovery.opened(now);
        assert_eq!(lost(&mut recovery, now), Next::Retry(2, RETRY_DELAYS[1]));
        recovery.manual();
        assert_eq!(lost(&mut recovery, now), Next::Stay);
        recovery.opened(now);
        assert_eq!(lost(&mut recovery, now), Next::Retry(1, RETRY_DELAYS[0]));
    }
}
