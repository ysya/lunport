//! `Session::shell`: a PTY shell, its size, a reader that falls behind, and what happens to a shell when its connection does not answer
//! or is gone.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::{engine, open_session, open_session_to, ShellProbe, SHELL_SERVER};
use crate::ssh::russh_engine::{EngineOptions, RusshEngine};
use crate::ssh::testing::fixture::Server;
use crate::ssh::testing::harness::tools;
use crate::ssh::testing::proxy::{Mode, Proxy};
use crate::ssh::testing::{eventually, fact};
use crate::ssh::{AuthMethod, Ended, Exit, Pty, SessionError, ShellChannel, Target};

const MIB: usize = 1024 * 1024;

fn pty(cols: u16, rows: u16) -> Pty {
    Pty { term: "xterm-256color".to_string(), cols, rows }
}

#[test]
fn a_pty_shell_prints_a_prompt_runs_a_command_and_reports_its_exit_status() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let session = open_session(&engine(), &server);

    let started = Instant::now();
    let shell = session.shell(pty(80, 24)).unwrap();
    assert_eq!(shell.exited(), None);
    let probe = ShellProbe::start(shell);
    // A POSIX sh prompt ends in "$ " (dash: "$ ", macOS bash as sh: "sh-3.2$ ").
    probe.wait_for_text(20, "$ ").expect("a prompt");
    fact("shell.first_prompt_ms", started.elapsed().as_millis());

    // "$((6*7))" is typed, "42" is printed: the echo of the typed line does not contain LUNPORT_42.
    probe.type_line("echo LUNPORT_$((6*7))");
    probe.wait_for_text(10, "LUNPORT_42").expect("the command's output");

    probe.type_line("exit 3");
    eventually("the shell to report its exit", 10, || probe.shell.exited().is_some());
    assert_eq!(probe.shell.exited(), Some(Exit::Code(3)));
    assert!(session.is_alive(), "the shell ended, the connection did not");
}

#[test]
fn the_size_given_with_the_pty_request_is_the_initial_size() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let session = open_session(&engine(), &server);

    let probe = ShellProbe::start(session.shell(pty(97, 31)).unwrap());
    probe.wait_for_text(20, "$ ").expect("a prompt");
    assert_eq!(probe.stty_size().expect("stty answers"), "31 97");
}

#[test]
fn a_window_change_while_the_shell_runs_is_applied() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let session = open_session(&engine(), &server);

    let probe = ShellProbe::start(session.shell(pty(80, 24)).unwrap());
    probe.wait_for_text(20, "$ ").expect("a prompt");
    probe.shell.window_change(100, 30).unwrap();
    assert_eq!(probe.stty_size().expect("stty answers"), "30 100");
}

/// Review focus. The user resizes the terminal the moment `lunport connect` starts: the broker has the size ready when `shell` returns
/// and sends it at once, before the prompt is even drawn. It must not be lost and must not hurt the shell.
#[test]
fn a_window_change_sent_right_after_the_shell_opens_is_applied() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let session = open_session(&engine(), &server);

    let shell = session.shell(pty(80, 24)).unwrap();
    shell.window_change(120, 40).unwrap();
    let probe = ShellProbe::start(shell);
    probe.wait_for_text(20, "$ ").expect("a prompt");
    assert_eq!(probe.stty_size().expect("stty answers"), "40 120");
}

#[test]
fn closing_a_shell_ends_its_reader_and_leaves_the_connection_and_other_shells_alone() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let session = open_session(&engine(), &server);

    let first = ShellProbe::start(session.shell(pty(80, 24)).unwrap());
    let second = ShellProbe::start(session.shell(pty(80, 24)).unwrap());
    first.wait_for_text(20, "$ ").expect("a prompt in the first shell");
    second.wait_for_text(20, "$ ").expect("a prompt in the second shell");

    first.shell.close();
    eventually("the closed shell to report that it ended", 10, || first.shell.exited().is_some());
    assert!(session.is_alive());
    second.type_line("echo STILL_$((1+1))");
    second.wait_for_text(10, "STILL_2").expect("the second shell still works");
}

/// The terminal has stopped reading (it hangs, or the CLI is busy) while the server keeps printing. The engine waits for it only for
/// `shell_reader_wait`; after that it drains the channel anyway, into a bounded queue: the connection is not held up (another command
/// runs at once on it), the bytes that did not fit are dropped, and the stream says so when the reader comes back.
#[test]
fn a_reader_that_stops_reading_does_not_hold_up_the_connection_and_the_gap_is_announced() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let small_queue = RusshEngine::with_options(EngineOptions {
        shell_queue_bytes: 64 * 1024,
        shell_reader_wait: Duration::from_millis(500),
        worker_threads: 2,
        ..EngineOptions::default()
    });
    let session = open_session(&small_queue, &server);

    let shell = session.shell(pty(80, 24)).unwrap();
    // Nobody reads yet. `yes` fills the queue in a moment and keeps going; the engine has given the reader up well before the two seconds
    // are over.
    shell.write(b"yes lunport\n").unwrap();
    std::thread::sleep(Duration::from_secs(2));

    let started = Instant::now();
    let other = session.exec("echo alive", Duration::from_secs(10), MIB).unwrap();
    fact("shell.paused_reader.exec_ms", started.elapsed().as_millis());
    assert_eq!(other.stdout, b"alive\n");
    assert!(started.elapsed() < Duration::from_secs(5), "the connection was held up: {:?}", started.elapsed());

    let probe = ShellProbe::start(shell);
    probe.wait_for_text(20, "Lunport dropped").expect("the stream announces the gap once the reader is back");
    let text = probe.text();
    assert!(text.contains("bytes of output because the terminal fell behind"), "{}", &text[text.len().saturating_sub(300)..]);
    probe.shell.close();
}

/// Reads a shell on a thread of its own, 4 KiB at a time with a pause after every read: a reader slower than the server.
struct SlowReader {
    seen: Arc<Mutex<Vec<u8>>>,
}

impl SlowReader {
    fn start(shell: &Arc<dyn ShellChannel>) -> SlowReader {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (reader, sink) = (Arc::clone(shell), Arc::clone(&seen));
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(count @ 1..) = reader.read(&mut buf) {
                sink.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(&buf[..count]);
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        SlowReader { seen }
    }

    /// Everything read, once it holds one of `needles`.
    fn text_with(&self, seconds: u64, needles: &[&str]) -> String {
        let mut checked = 0usize;
        eventually("the end of the output", seconds, || {
            let seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
            // Only what is new is searched, and a little before it: a needle can lie across two reads.
            let new = &seen[checked.saturating_sub(64)..];
            checked = seen.len();
            needles.iter().any(|needle| new.windows(needle.len()).any(|window| window == needle.as_bytes()))
        });
        String::from_utf8_lossy(&self.seen.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }
}

/// `text` holds every line of `seq 1 <last>`, in order.
fn assert_counts_to(text: &str, last: u32) {
    let numbers: Vec<u32> = text.lines().filter_map(|line| line.trim().parse().ok()).collect();
    assert_eq!(numbers.len(), last as usize, "every line arrived");
    assert!(numbers.iter().zip(1..).all(|(number, expected)| *number == expected), "in order");
}

/// The terminal reads more slowly than the server prints. The engine waits for it, which holds the server back the way a terminal that
/// cannot keep up always has, and nothing is lost.
#[test]
fn a_reader_slower_than_the_server_loses_nothing() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let small_queue = RusshEngine::with_options(EngineOptions { shell_queue_bytes: 64 * 1024, worker_threads: 2, ..EngineOptions::default() });
    let session = open_session(&small_queue, &server);

    let shell: Arc<dyn ShellChannel> = Arc::from(session.shell(pty(80, 24)).unwrap());
    let reader = SlowReader::start(&shell);
    // The prompt first: a line typed before it is run by dash right behind the prompt, and the first number would share the prompt's line.
    reader.text_with(20, &["$ "]);
    // About 1.5 MiB through a 64 KiB queue. "$((6*7))" is typed, "42" is printed: the echo of the typed line does not end the wait.
    shell.write(b"seq 1 200000; echo LUNPORT_$((6*7))\n").unwrap();
    let started = Instant::now();
    let text = reader.text_with(120, &["LUNPORT_42", "Lunport dropped"]);
    fact("shell.slow_reader.ms", started.elapsed().as_millis());
    let notice = text.find("Lunport dropped").map(|at| text[at..].chars().take(80).collect::<String>());
    assert_eq!(notice, None, "output was dropped");
    assert_counts_to(&text, 200_000);
    shell.close();
}

/// A streaming command's output is a protocol (a tmux control client's), with no terminal to print a notice on: a gap would break it, so
/// a reader that fell behind used to end the command. The engine waits for the reader instead.
#[test]
fn a_streaming_command_whose_reader_is_slower_than_the_server_runs_to_its_end() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let small_queue = RusshEngine::with_options(EngineOptions { shell_queue_bytes: 64 * 1024, worker_threads: 2, ..EngineOptions::default() });
    let session = open_session(&small_queue, &server);

    let shell: Arc<dyn ShellChannel> = Arc::from(session.stream_exec("seq 1 200000; echo LUNPORT_END").unwrap());
    let reader = SlowReader::start(&shell);
    eventually("the command to end", 120, || shell.exited().is_some());
    assert_eq!(shell.exited(), Some(Exit::Code(0)));
    assert_counts_to(&reader.text_with(60, &["LUNPORT_END"]), 200_000);
}

/// The engine is waiting for a reader that reads nothing when the shell is closed: the wait ends with the shell, not when its time is up.
#[test]
fn closing_a_shell_ends_the_wait_for_its_reader() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let patient = RusshEngine::with_options(EngineOptions {
        shell_queue_bytes: 64 * 1024,
        shell_reader_wait: Duration::from_secs(600),
        worker_threads: 2,
        ..EngineOptions::default()
    });
    let session = open_session(&patient, &server);

    let shell = session.shell(pty(80, 24)).unwrap();
    // Nobody reads. `yes` fills the queue in a moment, and the engine starts to wait.
    shell.write(b"yes lunport\n").unwrap();
    std::thread::sleep(Duration::from_secs(1));
    shell.close();
    eventually("the shell to end", 20, || shell.exited().is_some());
}

#[test]
fn a_closed_session_refuses_shells() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let session = open_session(&engine(), &server);
    session.close();
    assert!(matches!(session.shell(pty(80, 24)), Err(SessionError::Closed)));
}

/// Reads `shell` on a thread of its own until `read` returns 0. The thread keeps what it read and reports what `exited()` said at the very
/// moment the read returned 0 (`None` also when a read failed). It is blocked in `read` before anything else happens.
struct EndWatch {
    text: Arc<Mutex<Vec<u8>>>,
    exit: Receiver<Option<Exit>>,
}

impl EndWatch {
    fn start(shell: &Arc<dyn ShellChannel>) -> EndWatch {
        let (seen, exit) = std::sync::mpsc::channel();
        let text = Arc::new(Mutex::new(Vec::new()));
        let (shell, sink) = (Arc::clone(shell), Arc::clone(&text));
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match shell.read(&mut buf) {
                    Ok(0) => {
                        let _ = seen.send(shell.exited());
                        return;
                    }
                    Ok(count) => sink.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(&buf[..count]),
                    Err(_) => {
                        let _ = seen.send(None);
                        return;
                    }
                }
            }
        });
        EndWatch { text, exit }
    }

    /// Waits (up to `seconds`) until the shell has printed `needle`.
    fn wait_for_text(&self, seconds: u64, needle: &str) {
        let printed = || String::from_utf8_lossy(&self.text.lock().unwrap_or_else(PoisonError::into_inner)).contains(needle);
        eventually(&format!("the shell to print {needle:?}"), seconds, printed);
    }

    /// What `exited()` said when the read returned 0; `None` when the read did not end within ten seconds.
    fn exit_seen(&self) -> Option<Option<Exit>> {
        self.exit.recv_timeout(Duration::from_secs(10)).ok()
    }
}

/// Three threads that ask `shell` for its exit all the time, until this is dropped (which stops and joins them, also when the test
/// panics, so that they cannot go on spinning). They keep the lock of the exit busy, which holds the reader up between recording the
/// exit and closing the queue; if it ever closed the queue first, the thread that wakes up from `read` would be quick enough to see no
/// exit. Done right, the reader is not affected by them.
struct Askers {
    asking: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Askers {
    fn start(shell: &Arc<dyn ShellChannel>) -> Askers {
        let asking = Arc::new(AtomicBool::new(true));
        let threads = (0..3)
            .map(|_| {
                let (shell, asking) = (Arc::clone(shell), Arc::clone(&asking));
                std::thread::spawn(move || {
                    while asking.load(Ordering::Relaxed) {
                        let _ = shell.exited();
                    }
                })
            })
            .collect();
        Askers { asking, threads }
    }
}

impl Drop for Askers {
    fn drop(&mut self) {
        self.asking.store(false, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// A test that panics while the askers run must not leave three threads spinning for the rest of the test run: dropping the guard stops
/// and joins them, also while the panic unwinds.
#[test]
fn the_askers_stop_when_their_guard_is_dropped_by_a_panic() {
    /// Counts how often it was asked for its exit.
    struct Counting {
        asked: AtomicUsize,
    }

    impl ShellChannel for Counting {
        fn write(&self, _data: &[u8]) -> Result<(), SessionError> {
            Ok(())
        }
        fn read(&self, _buf: &mut [u8]) -> Result<usize, SessionError> {
            Ok(0)
        }
        fn window_change(&self, _cols: u16, _rows: u16) -> Result<(), SessionError> {
            Ok(())
        }
        fn exited(&self) -> Option<Exit> {
            self.asked.fetch_add(1, Ordering::Relaxed);
            None
        }
        fn close(&self) {}
    }

    let counting = Arc::new(Counting { asked: AtomicUsize::new(0) });
    let shell: Arc<dyn ShellChannel> = counting.clone();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _askers = Askers::start(&shell);
        for _ in 0..5000 {
            if counting.asked.load(Ordering::Relaxed) > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("the body of the test fails while the askers run");
    }));
    assert!(outcome.is_err(), "the body panicked");
    let asked = counting.asked.load(Ordering::Relaxed);
    assert!(asked > 0, "the askers did ask");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(counting.asked.load(Ordering::Relaxed), asked, "nobody asks any more once the guard is gone");
}

/// The reader records how the shell ended and only then closes the queue (`QueuedShell` promises that a `read` that returns 0 finds
/// `exited()` filled in), and it does close the queue when the shell ends, whoever is blocked in `read`. Twenty shells, one after the
/// other: the order is a matter of nanoseconds, so a single shell would hardly ever show a wrong one.
#[test]
fn when_a_blocked_read_returns_zero_the_exit_is_already_there() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let session = open_session(&engine(), &server);

    for round in 0..20 {
        let shell: Arc<dyn ShellChannel> = Arc::from(session.shell(pty(80, 24)).unwrap());
        let watch = EndWatch::start(&shell);
        let _askers = Askers::start(&shell);
        shell.write(b"exit 3\n").unwrap();
        let seen = watch.exit_seen().expect("a blocked read returns 0 when the shell ends");
        assert_eq!(seen, Some(Exit::Code(3)), "shell {round}: the exit is set when read returns 0");
    }
}

/// A local `close()` ends a blocked `read` the same way. A shell that was closed has no status to report: it ended as `Disconnected`.
/// The shell is closed once its prompt is there. Closed earlier, while its PTY is still being set up, it can stay stuck on the server for
/// ever (its child blocks in opening a terminal whose master is gone) and hold a session and a PTY of the machine; with enough of those
/// the machine runs out of PTYs and `shell()` fails. The server may have more sessions than the default ten for the same reason.
#[test]
fn a_local_close_ends_a_blocked_read_with_the_exit_already_set() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, &[SHELL_SERVER[0], "MaxSessions 50"]);
    let session = open_session(&engine(), &server);

    for round in 0..12 {
        let shell: Arc<dyn ShellChannel> = Arc::from(session.shell(pty(80, 24)).unwrap());
        let watch = EndWatch::start(&shell);
        let _askers = Askers::start(&shell);
        watch.wait_for_text(20, "$ ");
        shell.close();
        let seen = watch.exit_seen().expect("a blocked read returns 0 after close()");
        assert_eq!(seen, Some(Exit::Disconnected), "shell {round}: the exit is set when read returns 0");
    }
    assert!(session.is_alive(), "the shells were closed, the connection was not");
}

/// The broker drops a session when a tab goes away while the CLI may still hold the shell, and the engine can be dropped before either.
/// The shell keeps what it needs: its reads end (it was disconnected), and its calls answer `Closed` instead of waiting or panicking.
#[test]
fn a_shell_that_outlives_its_session_and_its_engine_ends_and_answers_closed() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let engine = engine();
    let session = open_session(&engine, &server);
    let probe = ShellProbe::start(session.shell(pty(80, 24)).unwrap());
    probe.wait_for_text(20, "$ ").expect("a prompt");

    drop(session);
    drop(engine);
    eventually("the orphaned shell to report its end", 10, || probe.shell.exited().is_some());
    assert_eq!(probe.shell.exited(), Some(Exit::Disconnected));
    eventually("a write to say that the connection is closed", 5, || probe.shell.write(b"x") == Err(SessionError::Closed));
    eventually("a window change to say that the connection is closed", 5, || probe.shell.window_change(100, 30) == Err(SessionError::Closed));
    probe.shell.close();
}

/// Once the connection is gone every call on a shell says so in the same way: `write` and `window_change` both answer `Closed`. (The
/// shell reports its end a moment before the last send of the session fails, so the calls are repeated until the answer is final.)
#[test]
fn a_shell_whose_session_was_closed_answers_closed_to_every_call() {
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let session = open_session(&engine(), &server);
    let probe = ShellProbe::start(session.shell(pty(80, 24)).unwrap());
    probe.wait_for_text(20, "$ ").expect("a prompt");

    session.close();
    eventually("the shell to report its end after the session closed", 10, || probe.shell.exited().is_some());
    eventually("a write to say that the connection is closed", 5, || probe.shell.write(b"x") == Err(SessionError::Closed));
    eventually("a window change to say that the connection is closed", 5, || probe.shell.window_change(10, 10) == Err(SessionError::Closed));
}

/// Review focus. The peer stops reading (its socket buffers are full, as on a dead link that keepalive has not given up on yet). Every
/// request of every channel goes through one small queue of the connection, and the connection stops emptying it then, so a request that
/// waits for room in it would hold up its caller for as long as the link stays dead. Each request is bounded: window changes come back
/// (as `Timeout`), and the close behind a command that ran out of time does not keep `exec` from returning. The cut at the end releases
/// everything that is still waiting.
///
/// The test assumes that the loopback connection and the proxy buffer less than the 15 MiB that the eight writers send: the engine takes
/// all of it from the writers and then cannot flush it to the silent link, and that is what fills the queue. This is what macOS does
/// (measured: all 960 chunks of 16 KiB are taken, and the window changes wait for room, and some of them time out). A platform that
/// buffers more does not wedge, and then the test fails with a message that says so instead of passing.
#[test]
fn requests_to_a_peer_that_stopped_reading_come_back_in_time_and_the_cut_releases_the_rest() {
    const BOUND: Duration = Duration::from_secs(20);
    const RESIZERS: u16 = 30;
    let Some(tools) = tools() else { return };
    let server = Server::start(&tools, SHELL_SERVER);
    let proxy = Proxy::start(server.sshd.port);
    let target = Target { hops: vec![server.hop_with("web", proxy.port, AuthMethod::Key { key_id: "k1".into() })] };
    let session = open_session_to(&engine(), &target, &server.vault("k1"));
    // Eight shells and the command make nine of the ten sessions sshd allows on one connection.
    let probes: Vec<ShellProbe> = (0..8).map(|_| ShellProbe::start(session.shell(pty(80, 24)).unwrap())).collect();
    for probe in &probes {
        probe.wait_for_text(20, "$ ").expect("a prompt");
    }

    // The command says that it runs before the link goes silent, whatever the load on the machine.
    let dir = tempfile::tempdir().expect("a temp dir");
    let marker = dir.path().join("started");
    let command = format!("touch '{}'; sleep 6", marker.display());
    let (exec_done, exec_outcome) = std::sync::mpsc::channel();
    let (resized, resizes) = std::sync::mpsc::channel();
    let mut resizes_back = Vec::new();
    let mut exec_back = None;
    let chunks_taken = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        // A command that is running when the link goes silent and runs out of time (after 4 s) when the queue is full already.
        scope.spawn(|| {
            let started = Instant::now();
            let result = session.exec(&command, Duration::from_secs(4), MIB);
            let _ = exec_done.send((result.map(|result| result.ended), started.elapsed()));
        });
        eventually("the command to start on the server", 10, || marker.exists());
        proxy.set(Mode::Blackhole);
        // Every shell is fed 1.9 MiB, which is more than the sockets and the proxy hold together, so the connection stops writing. It is
        // a little less than the 2 MiB window of a channel on purpose: a writer that used its window up waits for an adjustment that never
        // comes, and only the 30 s write limit would release it after the cut.
        for probe in &probes {
            let (shell, taken) = (Arc::clone(&probe.shell), &chunks_taken);
            scope.spawn(move || {
                let chunk = vec![b'a'; 16 * 1024];
                for _ in 0..120 {
                    if shell.write(&chunk).is_err() {
                        return;
                    }
                    taken.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
        // The link is full when no write has finished for half a second: that is waited for, not guessed (at most ten seconds).
        let (mut last, mut since) = (0, Instant::now());
        let patience = Instant::now() + Duration::from_secs(10);
        while Instant::now() < patience {
            std::thread::sleep(Duration::from_millis(50));
            let now = chunks_taken.load(Ordering::SeqCst);
            if now != last {
                (last, since) = (now, Instant::now());
            } else if last > 0 && since.elapsed() >= Duration::from_millis(500) {
                break;
            }
        }
        fact("shell.wedged_peer.chunks_taken_before_the_stall", last);
        // More window changes than the queue holds: the first ones may find room, the others have to wait for it.
        for call in 0..RESIZERS {
            let (shell, resized) = (Arc::clone(&probes[0].shell), resized.clone());
            scope.spawn(move || {
                let started = Instant::now();
                let result = shell.window_change(100 + call, 30);
                let _ = resized.send((result, started.elapsed()));
            });
        }
        drop(resized);

        // Collect without ever failing here: a panic would wait for threads that only the cut releases.
        let deadline = Instant::now() + BOUND;
        while resizes_back.len() < usize::from(RESIZERS) {
            match resizes.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(back) => resizes_back.push(back),
                Err(_) => break,
            }
        }
        exec_back = exec_outcome.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok();
        proxy.set(Mode::Cut);
    });

    let slowest = resizes_back.iter().map(|(_, waited)| waited.as_millis()).max().unwrap_or(0);
    let timed_out = resizes_back.iter().filter(|(result, _)| *result == Err(SessionError::Timeout)).count();
    fact("shell.wedged_peer.window_changes_back", format!("{} of {RESIZERS}, {timed_out} as Timeout, slowest {slowest} ms", resizes_back.len()));
    fact("shell.wedged_peer.exec", format!("{exec_back:?}"));
    assert_eq!(resizes_back.len(), usize::from(RESIZERS), "every window change came back within {BOUND:?}: {resizes_back:?}");
    // A window change that finds room in the queue returns in microseconds; one that waited a second or more found the queue full,
    // so the link wedged. Whether such a request then ends as Timeout or gets in when a slot frees (the command's close at its deadline,
    // another bounded send giving up) is a race between two bounds of SEND_LIMIT, measured both ways on the CI runner: not asserted.
    assert!(slowest >= 1_000, "no window change waited for room: the link did not wedge, so this test has shown nothing: {resizes_back:?}");
    assert!(resizes_back.iter().all(|(result, _)| matches!(result, Ok(()) | Err(SessionError::Timeout))), "{resizes_back:?}");
    let (ended, waited) = exec_back.expect("the command came back within the bound");
    assert_eq!(ended, Ok(Ended::TimedOut), "the close behind a command that ran out of time must not keep it from returning");
    assert!(waited >= Duration::from_secs(4) && waited < BOUND, "waited {waited:?}");
}
