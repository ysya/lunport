//! Whether a terminal outside the app may open the session it asks for. Any program of the same user can run `lunport connect`, so
//! the endpoint's check of who connects (Lunport's own executable) says nothing about who typed the command: the person is asked in a
//! window of the app, where the program that asks cannot answer.
//!
//! Two callers are not asked. A terminal the app itself has just opened for the host: the person asked for it in the app. And a shell
//! the person allowed before: the shell that ran the command directly, known by its pid and when it started, kept in memory only. What
//! the callers look like is read from the process table, which a program of the same user can stage, so it only decides what is
//! offered to the person and whom a launch from the app is meant for; nothing is admitted on it alone.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::ipc::peer::{self, ProcInfo, Shell};
use crate::session::broker::{Admission, Admitted};
use crate::session::connect::CancelToken;
use crate::session::connect_window::{ConnectAnswer, ConnectHub, ConnectRequest, ConnectSurface};
use crate::ssh::Target;

/// How long after the app opened a terminal for a host that terminal may connect without a question.
pub(super) const LAUNCH_WINDOW: Duration = Duration::from_secs(60);
/// The shells remembered at once; the oldest is forgotten first.
const REMEMBERED_SHELLS: usize = 256;
/// The launches waiting to be used; far more than a person starts in a minute.
const WAITING_LAUNCHES: usize = 64;

/// What the app remembers about terminals outside it, until it quits.
#[derive(Default)]
pub(super) struct Admissions {
    /// The host a terminal was opened for, and until when that counts.
    launches: Mutex<Vec<(String, Instant)>>,
    shells: Mutex<VecDeque<Shell>>,
}

impl Admissions {
    /// The app opens a terminal that will connect to `host_id`.
    pub(super) fn launched(&self, host_id: &str, now: Instant) {
        let mut launches = self.launches.lock().unwrap_or_else(PoisonError::into_inner);
        launches.retain(|(_, until)| *until >= now);
        if launches.len() == WAITING_LAUNCHES {
            launches.remove(0);
        }
        launches.push((host_id.to_string(), now + LAUNCH_WINDOW));
    }

    /// The terminal could not be opened after all.
    pub(super) fn forget_launch(&self, host_id: &str) {
        let mut launches = self.launches.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(latest) = launches.iter().rposition(|(host, _)| host == host_id) {
            launches.remove(latest);
        }
    }

    /// Uses up one launch for `host_id` that still counts.
    fn take_launch(&self, host_id: &str, now: Instant) -> bool {
        let mut launches = self.launches.lock().unwrap_or_else(PoisonError::into_inner);
        launches.retain(|(_, until)| *until >= now);
        let found = launches.iter().position(|(host, _)| host == host_id);
        found.map(|index| launches.remove(index)).is_some()
    }

    fn remembers(&self, shell: Shell) -> bool {
        self.shells.lock().unwrap_or_else(PoisonError::into_inner).contains(&shell)
    }

    fn remember(&self, shell: Shell) {
        let mut shells = self.shells.lock().unwrap_or_else(PoisonError::into_inner);
        if shells.contains(&shell) {
            return;
        }
        if shells.len() == REMEMBERED_SHELLS {
            shells.pop_front();
        }
        shells.push_back(shell);
    }
}

/// Who ran the command, as far as the process table says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Caller {
    /// The callers' names, the outermost first.
    pub requested_by: Vec<String>,
    /// The shell the command was typed into, when the callers look like a person at a terminal.
    pub shell: Option<Shell>,
    /// Whether nothing but shells stands between the command and its outermost caller, as when a terminal the app opened runs it.
    pub no_tool_between: bool,
}

/// The processes that ran the command: the chain of the connecting process without that process, which is Lunport (the endpoint
/// checked it), and without Lunport's console helper or another Lunport directly above it. The callers end where the app itself is
/// above them: a terminal the app runs as its own child is the outermost caller. `own` is the app's executable as the system
/// resolves it, and each process is compared the same way: Windows marks a resolved path, and a link leads to the same file.
fn callers_of(chain: Vec<ProcInfo>, own: Option<&Path>, helper: &str) -> Vec<ProcInfo> {
    let resolved = |process: &ProcInfo| process.path.as_deref().map(|path| std::fs::canonicalize(path).unwrap_or_else(|_| path.into()));
    let app = |process: &ProcInfo| own.is_some() && resolved(process).as_deref() == own;
    let beside_it = |process: &ProcInfo| match (own, resolved(process)) {
        (Some(own), Some(path)) => path.parent() == own.parent() && path.file_stem().is_some_and(|stem| stem.eq_ignore_ascii_case(helper)),
        _ => false,
    };
    chain.into_iter().skip(1).skip_while(|process| app(process) || beside_it(process)).take_while(|process| !app(process)).collect()
}

/// Who runs the `lunport connect` whose process is `pid`.
pub(super) fn caller_of(pid: u32) -> Caller {
    let own = std::env::current_exe().ok().map(|path| std::fs::canonicalize(&path).unwrap_or(path));
    let callers = callers_of(peer::process_chain(pid), own.as_deref(), crate::identity::current().console_helper);
    Caller { requested_by: peer::caller_names(&callers), shell: peer::typing_shell(&callers, peer::started_at), no_tool_between: peer::no_tool_between(&callers) }
}

/// The admission of one terminal outside the app.
pub(super) struct CliAdmission {
    pub admissions: Arc<Admissions>,
    pub hub: Arc<ConnectHub>,
    pub surface: Arc<dyn ConnectSurface>,
    pub caller: Box<dyn Fn() -> Caller + Send + Sync>,
    pub timeout: Duration,
}

impl Admission for CliAdmission {
    fn admit(&self, target: &Target, waiting: &dyn Fn(), cancel: &CancelToken) -> Admitted {
        let Some((destination, jumps)) = target.hops.split_last() else { return Admitted::Refused };
        let caller = (self.caller)();
        if caller.no_tool_between && self.admissions.take_launch(destination.id.as_str(), Instant::now()) {
            return Admitted::Yes;
        }
        if caller.shell.is_some_and(|shell| self.admissions.remembers(shell)) {
            return Admitted::Yes;
        }
        let request = ConnectRequest {
            id: String::new(),
            alias: destination.alias.clone(),
            user: destination.user.clone(),
            hostname: destination.hostname.clone(),
            port: destination.port,
            route: jumps.iter().map(|jump| jump.alias.clone()).collect(),
            requested_by: caller.requested_by,
            can_remember: caller.shell.is_some(),
        };
        waiting();
        match self.hub.ask(self.surface.as_ref(), request, self.timeout, cancel) {
            Some(ConnectAnswer::Terminal) => {
                // An answer that asks for more than was offered is this connection and no more.
                if let Some(shell) = caller.shell {
                    self.admissions.remember(shell);
                }
                Admitted::Yes
            }
            Some(ConnectAnswer::Once) => Admitted::Yes,
            Some(ConnectAnswer::Deny) => Admitted::Refused,
            None => Admitted::Unanswered,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::ssh::{AuthMethod, Hop};

    /// A window that answers every question at once as it was made to, or leaves it open, and keeps what it was asked.
    struct Window {
        hub: Arc<ConnectHub>,
        answer: Option<ConnectAnswer>,
        asked: Mutex<Vec<ConnectRequest>>,
    }

    impl ConnectSurface for Window {
        fn changed(&self, pending: &[ConnectRequest]) {
            for request in pending {
                self.asked.lock().unwrap().push(request.clone());
                if let Some(answer) = self.answer {
                    let _ = self.hub.resolve(&request.id, answer);
                }
            }
        }
    }

    struct World {
        admission: CliAdmission,
        window: Arc<Window>,
        waited: AtomicUsize,
    }

    impl World {
        fn admit(&self, target: &Target) -> Admitted {
            let waiting = || {
                self.waited.fetch_add(1, Ordering::SeqCst);
            };
            self.admission.admit(target, &waiting, &CancelToken::default())
        }
        fn asked(&self) -> Vec<ConnectRequest> {
            self.window.asked.lock().unwrap().clone()
        }
    }

    fn world_sharing(admissions: &Arc<Admissions>, caller: Caller, answer: Option<ConnectAnswer>) -> World {
        let hub = Arc::new(ConnectHub::default());
        let window = Arc::new(Window { hub: Arc::clone(&hub), answer, asked: Mutex::new(Vec::new()) });
        let admission = CliAdmission {
            admissions: Arc::clone(admissions),
            hub,
            surface: window.clone(),
            caller: Box::new(move || caller.clone()),
            timeout: Duration::from_millis(if answer.is_some() { 5_000 } else { 60 }),
        };
        World { admission, window, waited: AtomicUsize::new(0) }
    }

    fn world(caller: Caller, answer: Option<ConnectAnswer>) -> World {
        world_sharing(&Arc::new(Admissions::default()), caller, answer)
    }

    fn at_a_terminal(shell: Shell) -> Caller {
        Caller { requested_by: vec!["iTerm".into(), "zsh".into()], shell: Some(shell), no_tool_between: true }
    }

    fn by_a_tool() -> Caller {
        Caller { requested_by: vec!["iTerm".into(), "zsh".into(), "node".into(), "zsh".into()], shell: None, no_tool_between: false }
    }

    const SHELL: Shell = Shell { pid: 40, started: 7 };

    fn host(alias: &str) -> Hop {
        Hop::new(&format!("id-{alias}"), alias, &format!("{alias}.example.com"), 22, "frank", AuthMethod::Password)
    }

    fn web() -> Target {
        Target { hops: vec![host("web-1")] }
    }

    #[test]
    fn a_terminal_the_app_opened_is_admitted_once_for_its_host_within_a_minute() {
        let world = world(at_a_terminal(SHELL), Some(ConnectAnswer::Deny));
        world.admission.admissions.launched("id-web-1", Instant::now());
        assert_eq!(world.admit(&web()), Admitted::Yes);
        assert!(world.asked().is_empty() && world.waited.load(Ordering::SeqCst) == 0, "nobody is asked and the terminal is not kept waiting");
        assert_eq!(world.admit(&web()), Admitted::Refused, "the launch is used up: the next connection is asked about");
        assert_eq!(world.asked().len(), 1);

        let admissions = Admissions::default();
        let opened = Instant::now();
        admissions.launched("id-web-1", opened);
        assert!(!admissions.take_launch("id-web-1", opened + LAUNCH_WINDOW + Duration::from_millis(1)), "too late");
        admissions.launched("id-web-1", opened);
        assert!(admissions.take_launch("id-web-1", opened + LAUNCH_WINDOW - Duration::from_secs(1)));
        admissions.launched("id-web-1", opened);
        admissions.forget_launch("id-web-1");
        assert!(!admissions.take_launch("id-web-1", opened), "a terminal that could not be opened leaves nothing behind");
    }

    #[test]
    fn a_launch_counts_for_its_host_only_and_not_for_a_tool_that_runs_the_command() {
        let admissions = Arc::new(Admissions::default());
        admissions.launched("id-web-1", Instant::now());
        let tool = world_sharing(&admissions, by_a_tool(), Some(ConnectAnswer::Deny));
        assert_eq!(tool.admit(&web()), Admitted::Refused, "a tool that runs the command is asked about");
        let terminal = world_sharing(&admissions, at_a_terminal(SHELL), Some(ConnectAnswer::Deny));
        assert_eq!(terminal.admit(&Target { hops: vec![host("db-1")] }), Admitted::Refused, "another host is asked about");
        assert_eq!(terminal.admit(&Target { hops: vec![host("bastion"), host("web-1")] }), Admitted::Yes, "the launch was left for the host it was made for");
    }

    #[test]
    fn a_remembered_shell_is_not_asked_again_and_another_shell_is() {
        let admissions = Arc::new(Admissions::default());
        let world = world_sharing(&admissions, at_a_terminal(SHELL), Some(ConnectAnswer::Terminal));
        assert_eq!(world.admit(&web()), Admitted::Yes);
        assert_eq!(world.admit(&Target { hops: vec![host("db-1")] }), Admitted::Yes, "whatever host it connects to next");
        assert_eq!((world.asked().len(), world.waited.load(Ordering::SeqCst)), (1, 1), "asked the first time only");
        let later_process = world_sharing(&admissions, at_a_terminal(Shell { pid: 40, started: 8 }), Some(ConnectAnswer::Deny));
        assert_eq!(later_process.admit(&web()), Admitted::Refused, "a later process with the same pid is another shell");
        let other = world_sharing(&admissions, at_a_terminal(Shell { pid: 41, started: 7 }), Some(ConnectAnswer::Deny));
        assert_eq!(other.admit(&web()), Admitted::Refused);
    }

    #[test]
    fn allow_once_remembers_nothing() {
        let world = world(at_a_terminal(SHELL), Some(ConnectAnswer::Once));
        assert_eq!((world.admit(&web()), world.admit(&web())), (Admitted::Yes, Admitted::Yes));
        assert_eq!(world.asked().len(), 2);
    }

    #[test]
    fn a_caller_without_a_shell_is_asked_every_time_whatever_the_answer() {
        let world = world(by_a_tool(), Some(ConnectAnswer::Terminal));
        assert_eq!((world.admit(&web()), world.admit(&web())), (Admitted::Yes, Admitted::Yes));
        let asked = world.asked();
        assert_eq!(asked.len(), 2);
        assert!(asked.iter().all(|request| !request.can_remember), "the window does not offer what cannot be kept");
    }

    #[test]
    fn a_refusal_and_no_answer_are_told_apart() {
        assert_eq!(world(at_a_terminal(SHELL), Some(ConnectAnswer::Deny)).admit(&web()), Admitted::Refused);
        let silent = world(at_a_terminal(SHELL), None);
        assert_eq!(silent.admit(&web()), Admitted::Unanswered);
        assert_eq!(silent.waited.load(Ordering::SeqCst), 1, "the terminal is told it waits");
        assert!(silent.admission.hub.pending().is_empty(), "the question is gone with its time");
    }

    #[test]
    fn the_question_names_the_host_its_route_and_who_asks() {
        let world = world(at_a_terminal(SHELL), Some(ConnectAnswer::Once));
        world.admit(&Target { hops: vec![host("bastion"), host("inner"), host("web-1")] });
        let asked = world.asked().remove(0);
        assert_eq!((asked.alias.as_str(), asked.user.as_str(), asked.hostname.as_str(), asked.port), ("web-1", "frank", "web-1.example.com", 22));
        assert_eq!(asked.route, ["bastion", "inner"]);
        assert_eq!(asked.requested_by, ["iTerm", "zsh"]);
        assert!(asked.can_remember);
    }

    #[test]
    fn the_oldest_remembered_shell_is_forgotten_past_the_limit() {
        let admissions = Admissions::default();
        for pid in 0..=REMEMBERED_SHELLS as u32 {
            admissions.remember(Shell { pid, started: 1 });
        }
        assert!(!admissions.remembers(Shell { pid: 0, started: 1 }));
        assert!(admissions.remembers(Shell { pid: 1, started: 1 }) && admissions.remembers(Shell { pid: REMEMBERED_SHELLS as u32, started: 1 }));
        admissions.remember(Shell { pid: 1, started: 1 });
        assert_eq!(admissions.shells.lock().unwrap().len(), REMEMBERED_SHELLS, "a shell is kept once");
    }

    #[test]
    fn the_callers_are_what_ran_the_command_without_lunport_itself() {
        let process = |pid: u32, path: &str| ProcInfo { pid, ppid: pid - 1, path: Some(path.to_string()), argv: Vec::new() };
        let pids = |callers: Vec<ProcInfo>| callers.iter().map(|process| process.pid).collect::<Vec<_>>();
        let own = Path::new("/opt/lunport/lunport");
        let typed = vec![process(9, "/opt/lunport/lunport"), process(8, "/bin/zsh"), process(7, "/usr/bin/kitty")];
        assert_eq!(pids(callers_of(typed.clone(), Some(own), "lunport-cli")), [8, 7]);
        assert_eq!(pids(callers_of(typed, None, "lunport-cli")), [8, 7], "the connecting process is Lunport whatever its path reads as");
        let through_the_helper = vec![process(9, "/opt/lunport/lunport"), process(8, "/opt/lunport/Lunport-CLI.exe"), process(7, "/bin/zsh")];
        assert_eq!(pids(callers_of(through_the_helper, Some(own), "lunport-cli")), [7]);
        let lookalike = vec![process(9, "/opt/lunport/lunport"), process(8, "/tmp/lunport-cli"), process(7, "/bin/zsh")];
        assert_eq!(pids(callers_of(lookalike, Some(own), "lunport-cli")), [8, 7], "a program of that name from elsewhere is a caller");
        // A terminal the app runs as its own child, as it does on Linux: the app is where the callers end, not a caller.
        let started_by_the_app = vec![process(9, "/opt/lunport/lunport"), process(8, "/usr/bin/kitty"), process(7, "/opt/lunport/lunport"), process(6, "/usr/bin/gnome-shell")];
        assert_eq!(pids(callers_of(started_by_the_app, Some(own), "lunport-cli")), [8]);
        assert!(callers_of(Vec::new(), Some(own), "lunport-cli").is_empty());
    }

    #[test]
    fn lunport_is_recognised_however_the_system_spells_its_path() {
        let process = |pid: u32, path: &Path| ProcInfo { pid, ppid: pid - 1, path: Some(path.to_string_lossy().into_owned()), argv: Vec::new() };
        let pids = |callers: Vec<ProcInfo>| callers.iter().map(|process| process.pid).collect::<Vec<_>>();
        // The path a process is listed with and the resolved one differ on Windows, which marks a resolved path.
        let listed = std::env::current_exe().unwrap();
        let own = std::fs::canonicalize(&listed).unwrap();
        let chain = vec![process(9, &listed), process(8, &listed), process(7, Path::new("/bin/zsh"))];
        assert_eq!(pids(callers_of(chain, Some(&own), "lunport-cli")), [7]);
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let link = dir.path().join("lunport");
            std::os::unix::fs::symlink(&own, &link).unwrap();
            let through_a_link = vec![process(9, &own), process(8, &link), process(7, Path::new("/bin/zsh"))];
            assert_eq!(pids(callers_of(through_a_link, Some(&own), "lunport-cli")), [7]);
        }
    }
}
