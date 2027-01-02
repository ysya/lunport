//! The gcloud CLI, for the account actions of the Google Cloud page. Everything else
//! Lunport does with Google reads gcloud's files and calls Google itself; only signing in, removing an account and changing gcloud's
//! active account run gcloud, since those are gcloud's own state.
//!
//! `locate` finds the executable: a GUI app on macOS does not get the login shell's `PATH`, so after Lunport's own `PATH` it looks in the
//! places gcloud's installers use and, last, asks the login shell once. `run` starts it with an argument list (never through a shell),
//! with stdin closed and prompts off, bounded and cancellable, one run at a time. Its output is never logged.

use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long the login shell may take to say where gcloud is.
const SHELL_BOUND: Duration = Duration::from_secs(5);

/// How long gcloud may take to say its version, the first time after an update included.
const START_BOUND: Duration = Duration::from_secs(10);

/// The file names gcloud's executable has here.
fn executable_names(windows: bool) -> &'static [&'static str] {
    if windows {
        &["gcloud.cmd", "gcloud.exe"]
    } else {
        &["gcloud"]
    }
}

/// The directories gcloud's installers put it in, after `PATH`: Homebrew (formula and cask, Apple silicon and Intel), the official
/// archive in the home folder, the Linux packages and snap; on Windows the Cloud SDK installer's per-user and machine-wide places.
pub fn known_places(var: &dyn Fn(&str) -> Option<String>, home: Option<&Path>, windows: bool) -> Vec<PathBuf> {
    let set = |name: &str| var(name).filter(|value| !value.is_empty());
    if windows {
        let sdk = |root: String| PathBuf::from(format!("{root}\\Google\\Cloud SDK\\google-cloud-sdk\\bin"));
        return ["LOCALAPPDATA", "ProgramFiles(x86)", "ProgramFiles"].into_iter().filter_map(set).map(sdk).collect();
    }
    let mut places: Vec<PathBuf> = [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/opt/homebrew/share/google-cloud-sdk/bin",
        "/usr/local/share/google-cloud-sdk/bin",
        "/opt/homebrew/Caskroom/google-cloud-sdk/latest/google-cloud-sdk/bin",
        "/usr/local/Caskroom/google-cloud-sdk/latest/google-cloud-sdk/bin",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    if let Some(home) = home {
        places.push(home.join("google-cloud-sdk").join("bin"));
    }
    places.extend(["/usr/lib/google-cloud-sdk/bin", "/usr/share/google-cloud-sdk/bin", "/snap/bin", "/usr/bin"].into_iter().map(PathBuf::from));
    places
}

/// Whether `path` is a file this computer can run: a regular file (a link to one included) and, on Unix, one with an execute bit.
pub fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else { return false };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    true
}

/// Where gcloud is, looked for in order: each directory of `PATH`, the installers' places (`known_places`), then, away from Windows,
/// what `shell` answers (the login shell's own lookup, `login_shell_lookup`, which runs only when nothing else found it).
pub fn locate_in(var: &dyn Fn(&str) -> Option<String>, home: Option<&Path>, windows: bool, shell: &dyn Fn() -> Option<PathBuf>) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = var("PATH").map(|path| std::env::split_paths(&path).collect()).unwrap_or_default();
    dirs.extend(known_places(var, home, windows));
    locate_among(&dirs, windows, shell)
}

/// The first executable gcloud in `dirs`, in order, else (away from Windows) what `shell` answers.
pub fn locate_among(dirs: &[PathBuf], windows: bool, shell: &dyn Fn() -> Option<PathBuf>) -> Option<PathBuf> {
    let found = dirs
        .iter()
        .flat_map(|dir| executable_names(windows).iter().map(move |name| dir.join(name)))
        .find(|candidate| candidate.is_absolute() && is_executable(candidate));
    match found {
        Some(path) => Some(path),
        None if !windows => shell(),
        None => None,
    }
}

/// What a login shell's `command -v gcloud` printed, when it is an answer: the last non-empty line, one absolute path to an executable
/// file named `gcloud`. An interactive shell may print a banner first; an alias or a function (`command -v` prints those as they are
/// defined) is no answer.
pub fn shell_answer(stdout: &str) -> Option<PathBuf> {
    let line = stdout.lines().map(str::trim).rfind(|line| !line.is_empty())?;
    let path = PathBuf::from(line);
    (path.is_absolute() && path.file_name().is_some_and(|name| name == "gcloud") && is_executable(&path)).then_some(path)
}

/// The login shell's answer to where gcloud is (`$SHELL -i -l -c 'command -v gcloud'`): interactive as well as a login shell, since
/// gcloud's installer adds itself to `PATH` in `.zshrc` or `.bashrc`, which only an interactive shell reads. stdin is closed and the
/// shell is stopped after `bound`. `None` when `shell` is not an absolute path to an executable file, or when no answer came.
pub fn login_shell_lookup(shell: &Path, bound: Duration) -> Option<PathBuf> {
    if !shell.is_absolute() || !is_executable(shell) {
        return None;
    }
    let mut command = crate::process::background_command(shell);
    command.args(["-i", "-l", "-c", "command -v gcloud"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = crate::process::spawn(&mut command).ok()?;
    let mut stdout = child.stdout.take()?;
    let (sent, received) = mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        let _ = sent.send(text);
    });
    let deadline = Instant::now() + bound;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    shell_answer(&received.recv_timeout(Duration::from_secs(1)).ok()?)
}

/// What `locate` last found, for the app's run.
static LOCATED: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Where gcloud is on this computer, found once for the app's run (`locate_in` over this process's environment and `$SHELL`, `/bin/sh`
/// when that is not an absolute path) and looked for again when the file found is gone.
pub fn locate() -> Option<PathBuf> {
    let mut located = LOCATED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(path) = located.as_ref().filter(|path| is_executable(path)) {
        return Some(path.clone());
    }
    let shell = || {
        let shell = std::env::var_os("SHELL").map(PathBuf::from).filter(|shell| shell.is_absolute()).unwrap_or_else(|| PathBuf::from("/bin/sh"));
        login_shell_lookup(&shell, SHELL_BOUND)
    };
    *located = locate_in(&|name| std::env::var(name).ok(), dirs::home_dir().as_deref(), cfg!(windows), &shell);
    located.clone()
}

/// Forgets where gcloud was and that it started, so that both are looked at again (the page's **Check again**).
pub fn relocate() {
    *LOCATED.lock().unwrap_or_else(PoisonError::into_inner) = None;
    *STARTED.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

/// The gcloud that started for `installed`, with its version, for the app's run.
static STARTED: Mutex<Option<(PathBuf, String)>> = Mutex::new(None);

/// gcloud on this computer and whether it starts, or none when `locate` finds none. Once it has started it is not asked again until
/// `relocate`, or until it is another file; one that does not start is asked every time, since the person may have repaired it.
pub fn installed() -> Option<Installed> {
    let path = locate()?;
    let known = STARTED.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if let Some((_, version)) = known.filter(|(started, _)| *started == path) {
        return Some(Installed { path, starts: Ok(Some(version)) });
    }
    let starts = starts(&path, START_BOUND);
    if let Ok(Some(version)) = &starts {
        *STARTED.lock().unwrap_or_else(PoisonError::into_inner) = Some((path.clone(), version.clone()));
    }
    Some(Installed { path, starts })
}

/// One gcloud run: the executable, its arguments (never one string a shell would split), how long it may take and the configuration
/// directory it works on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub path: PathBuf,
    pub args: Vec<String>,
    pub bound: Duration,
    /// A named profile's directory; `None` leaves gcloud to find its own, as in a terminal.
    pub config_dir: Option<PathBuf>,
    /// What else its environment says.
    pub env: &'static [(&'static str, &'static str)],
}

/// What of Lunport's own environment would have gcloud work as another account than the one the directory it is given holds: an active
/// configuration, an account, project or credentials chosen for the default directory.
fn overrides_sign_in(name: &str) -> bool {
    matches!(name, "CLOUDSDK_ACTIVE_CONFIG_NAME" | "CLOUDSDK_CORE_ACCOUNT" | "CLOUDSDK_CORE_PROJECT" | "GOOGLE_APPLICATION_CREDENTIALS") || name.starts_with("CLOUDSDK_AUTH_")
}

/// The `PATH` for the gcloud at `gcloud`, away from Windows: `inherited`, Lunport's own, in its order, then the directory gcloud is in and
/// the places its installers use (`known_places`). gcloud is a script that looks for a Python on `PATH`; an app started from the macOS Dock
/// has only the system's directories there, whose Python gcloud refuses as too old. `None` leaves `PATH` as it is.
fn child_path(inherited: Option<&OsStr>, gcloud: &Path, home: Option<&Path>) -> Option<OsString> {
    let mut dirs: Vec<PathBuf> = std::env::split_paths(inherited?).collect();
    for dir in gcloud.parent().map(Path::to_path_buf).into_iter().chain(known_places(&|_| None, home, false)) {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    std::env::join_paths(dirs).ok()
}

/// What a finished run printed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
}

/// Why a run gave no success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliError {
    /// Another gcloud action is still running.
    Busy,
    Cancelled,
    TimedOut { bound: Duration },
    /// gcloud ended with a failure; `line` is what it said about it (`failure_line`).
    Failed { line: String },
    /// gcloud could not be started.
    Spawn(String),
}

impl CliError {
    /// The sentence for the person: `action` completes "gcloud could not …" (`sign in`, `remove frank@example.com`).
    pub fn sentence(&self, action: &str) -> String {
        match self {
            CliError::Busy => "Another gcloud action is still running.".into(),
            CliError::Cancelled => "Cancelled.".into(),
            CliError::TimedOut { bound } => {
                let minutes = bound.as_secs().div_ceil(60).max(1);
                format!("gcloud did not finish within {minutes} minute{}.", if minutes == 1 { "" } else { "s" })
            }
            CliError::Failed { line } if line.is_empty() => format!("gcloud could not {action}."),
            CliError::Failed { line } => format!("gcloud could not {action}: {line}"),
            CliError::Spawn(reason) => format!("Lunport could not start gcloud: {reason}"),
        }
    }
}

/// The longest line `failure_line` keeps, in characters.
const MAX_LINE: usize = 300;

/// What gcloud said about a failure: its last `ERROR:` line, without the prefix and cut to `MAX_LINE` characters. The page shows it, so
/// nothing else gcloud printed is taken; empty when it named no error.
pub fn failure_line(stderr: &str) -> String {
    let line = stderr.lines().rev().find_map(|line| line.trim().strip_prefix("ERROR:")).unwrap_or("");
    line.trim().chars().take(MAX_LINE).collect()
}

/// The sign-in page gcloud asks the browser to open, when `line` names one: its first `https://accounts.google.com/` word.
pub fn sign_in_url(line: &str) -> Option<String> {
    line.split_whitespace().find(|word| word.starts_with("https://accounts.google.com/")).map(str::to_string)
}

/// gcloud on this computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub path: PathBuf,
    /// Whether it starts (`starts`).
    pub starts: Result<Option<String>, String>,
}

/// A run that only asks gcloud its version leaves no log behind and asks Google nothing.
const QUIET: &[(&str, &str)] = &[
    ("CLOUDSDK_CORE_DISABLE_FILE_LOGGING", "1"),
    ("CLOUDSDK_CORE_DISABLE_USAGE_REPORTING", "1"),
    ("CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK", "1"),
    ("CLOUDSDK_SURVEY_DISABLE_PROMPTS", "1"),
];

/// Whether the gcloud at `path` starts, as `run` would start it: the version it gives, or what it says is wrong (empty when it names no
/// error). Being there is not enough: gcloud needs a Python it supports. `Ok(None)` when it cannot be told, since gcloud took longer than
/// `bound` or is running an action already; it may well work then.
pub fn starts(path: &Path, bound: Duration) -> Result<Option<String>, String> {
    let version = Run { path: path.to_path_buf(), args: vec!["version".into()], bound, config_dir: None, env: QUIET };
    match run(&version, &AtomicBool::new(false), &mut |_| {}) {
        Ok(output) => Ok(output.stdout.lines().map(str::trim).find(|line| line.starts_with("Google Cloud SDK ")).map(str::to_string)),
        Err(CliError::Busy | CliError::Cancelled | CliError::TimedOut { .. }) => Ok(None),
        Err(CliError::Failed { line }) => Err(line),
        Err(CliError::Spawn(reason)) => Err(reason),
    }
}

/// Whether a run is going on: gcloud's actions change gcloud's own files, so they never overlap.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Taken by every test that runs gcloud, in any module: `RUNNING` is process-wide.
#[cfg(test)]
pub(crate) static TEST_RUNS: Mutex<()> = Mutex::new(());

/// Holds `RUNNING` for one run.
struct Turn;

impl Turn {
    fn take() -> Option<Turn> {
        RUNNING.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok().then_some(Turn)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}

/// Runs gcloud as `run` says, with stdin closed and `CLOUDSDK_CORE_DISABLE_PROMPTS=1` (a question takes its default instead of waiting
/// for an answer nobody can type), on Windows without a console window. Every line gcloud writes to stderr is handed to `on_line` as it
/// comes (the sign-in dialog shows the sign-in page's address from it). `cancel` is looked at every 100 ms; a cancelled run, or one past
/// its bound, is killed. Blocks: a plain thread or `spawn_blocking`.
pub fn run(run: &Run, cancel: &AtomicBool, on_line: &mut dyn FnMut(&str)) -> Result<Output, CliError> {
    let _turn = Turn::take().ok_or(CliError::Busy)?;
    let mut command = crate::process::background_command(&run.path);
    command.args(&run.args).env("CLOUDSDK_CORE_DISABLE_PROMPTS", "1").envs(run.env.iter().copied()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if !cfg!(windows) {
        if let Some(path) = child_path(std::env::var_os("PATH").as_deref(), &run.path, dirs::home_dir().as_deref()) {
            command.env("PATH", path);
        }
    }
    if let Some(dir) = &run.config_dir {
        for (name, _) in std::env::vars_os() {
            if name.to_str().is_some_and(overrides_sign_in) {
                command.env_remove(name);
            }
        }
        command.env("CLOUDSDK_CONFIG", dir);
    }
    let mut child = crate::process::spawn(&mut command).map_err(|error| CliError::Spawn(error.to_string()))?;
    let (Some(mut stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CliError::Spawn("its output could not be read".into()));
    };
    let (lines_sent, lines) = mpsc::channel::<String>();
    let errors = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if lines_sent.send(line).is_err() {
                break;
            }
        }
    });
    let output = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + run.bound;
    let mut stderr_text = String::new();
    let mut take_lines = |stderr_text: &mut String| {
        for line in lines.try_iter() {
            on_line(&line);
            stderr_text.push_str(&line);
            stderr_text.push('\n');
        }
    };
    let status: ExitStatus = loop {
        take_lines(&mut stderr_text);
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CliError::Spawn(error.to_string()));
            }
        }
        let stop = if cancel.load(Ordering::Acquire) {
            Some(CliError::Cancelled)
        } else if Instant::now() >= deadline {
            Some(CliError::TimedOut { bound: run.bound })
        } else {
            None
        };
        if let Some(stop) = stop {
            let _ = child.kill();
            let _ = child.wait();
            return Err(stop);
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    // The streams close with the process (a grandchild that kept them open is not waited for past a second).
    let _ = errors.join();
    take_lines(&mut stderr_text);
    let stdout = output.join().unwrap_or_default();
    if status.success() {
        Ok(Output { stdout, stderr: stderr_text })
    } else {
        Err(CliError::Failed { line: failure_line(&stderr_text) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use super::TEST_RUNS as SERIAL;

    fn env(pairs: &[(&str, String)]) -> impl Fn(&str) -> Option<String> {
        let map: BTreeMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        move |name| map.get(name).cloned()
    }

    #[cfg(unix)]
    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn gcloud_is_found_in_the_first_directory_that_has_it_else_by_the_shell() {
        let root = tempfile::tempdir().unwrap();
        let (first, second, empty) = (root.path().join("first"), root.path().join("second"), root.path().join("empty"));
        for dir in [&first, &second, &empty] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let in_second = script(&second, "gcloud", "exit 0");
        std::fs::write(first.join("gcloud"), "not a program").unwrap();
        let from_shell = || Some(PathBuf::from("/from/the/shell/gcloud"));
        let dirs = [first.clone(), second.clone()];
        assert_eq!(locate_among(&dirs, false, &from_shell), Some(in_second), "a file that cannot run is passed over");
        let in_first = script(&first, "gcloud", "exit 0");
        assert_eq!(locate_among(&dirs, false, &from_shell), Some(in_first), "the first directory wins");
        assert_eq!(locate_among(&[empty.clone()], false, &from_shell), Some(PathBuf::from("/from/the/shell/gcloud")), "the shell, last");
        assert_eq!(locate_among(&[empty], true, &from_shell), None, "no shell on Windows");
    }

    #[test]
    fn a_named_profiles_gcloud_takes_no_sign_in_from_lunports_environment() {
        for name in ["CLOUDSDK_ACTIVE_CONFIG_NAME", "CLOUDSDK_CORE_ACCOUNT", "CLOUDSDK_CORE_PROJECT", "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", "GOOGLE_APPLICATION_CREDENTIALS"] {
            assert!(overrides_sign_in(name), "{name}");
        }
        for name in ["CLOUDSDK_PYTHON", "CLOUDSDK_PROXY_ADDRESS", "HTTPS_PROXY", "PATH", "HOME"] {
            assert!(!overrides_sign_in(name), "{name} is how gcloud runs, not who it is");
        }
    }

    #[test]
    fn path_comes_before_the_installers_places_and_the_home_archive_is_one_of_them() {
        let home = PathBuf::from("/home/frank");
        let places = known_places(&|_| None, Some(&home), false);
        assert!(places.contains(&home.join("google-cloud-sdk/bin")));
        assert!(places.contains(&PathBuf::from("/opt/homebrew/bin")));
        // `locate_in` looks in PATH first: a gcloud there is found before any known place's.
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            let gcloud = script(root.path(), "gcloud", "exit 0");
            let path = env(&[("PATH", root.path().display().to_string())]);
            assert_eq!(locate_in(&path, Some(&home), false, &|| None), Some(gcloud));
        }
    }

    #[test]
    fn the_windows_places_are_the_cloud_sdk_installers() {
        let var = env(&[("LOCALAPPDATA", r"C:\Users\frank\AppData\Local".into()), ("ProgramFiles", r"C:\Program Files".into())]);
        let places: Vec<String> = known_places(&var, None, true).iter().map(|p| p.display().to_string()).collect();
        assert_eq!(
            places,
            [r"C:\Users\frank\AppData\Local\Google\Cloud SDK\google-cloud-sdk\bin", r"C:\Program Files\Google\Cloud SDK\google-cloud-sdk\bin"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_shell_answer_is_one_absolute_path_to_gcloud() {
        let root = tempfile::tempdir().unwrap();
        let gcloud = script(root.path(), "gcloud", "exit 0");
        let shown = gcloud.display().to_string();
        assert_eq!(shell_answer(&format!("Welcome back!\n{shown}\n")), Some(gcloud.clone()), "a banner before it");
        assert_eq!(shell_answer("gcloud\n"), None, "relative");
        assert_eq!(shell_answer("alias gcloud='docker run gcloud'\n"), None, "an alias");
        assert_eq!(shell_answer(""), None);
        let other = script(root.path(), "gsutil", "exit 0");
        assert_eq!(shell_answer(&other.display().to_string()), None, "another program");
    }

    #[cfg(unix)]
    #[test]
    fn the_login_shell_is_asked_and_a_slow_one_is_stopped() {
        let root = tempfile::tempdir().unwrap();
        let gcloud = script(root.path(), "gcloud", "exit 0");
        let shell = script(root.path(), "fake-shell", &format!("echo 'motd'; echo '{}'", gcloud.display()));
        assert_eq!(login_shell_lookup(&shell, Duration::from_secs(5)), Some(gcloud));
        let slow = script(root.path(), "slow-shell", "sleep 5");
        let started = Instant::now();
        assert_eq!(login_shell_lookup(&slow, Duration::from_millis(200)), None);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(login_shell_lookup(Path::new("sh"), Duration::from_secs(1)), None, "not an absolute path");
    }

    #[test]
    fn the_failure_line_is_gclouds_error_and_nothing_else_it_printed() {
        assert_eq!(failure_line("Revoking...\nERROR: (gcloud.auth.revoke) No credentials available to revoke.\n"), "(gcloud.auth.revoke) No credentials available to revoke.");
        assert_eq!(failure_line("one\n\ntwo\n"), "", "a line gcloud does not call an error is not shown");
        assert_eq!(failure_line(""), "");
        assert_eq!(failure_line(&format!("ERROR: {}", "x".repeat(400))).chars().count(), MAX_LINE);
    }

    #[cfg(unix)]
    #[test]
    fn gcloud_gets_lunports_path_first_then_the_places_its_python_may_be() {
        let (home, gcloud) = (PathBuf::from("/home/frank"), PathBuf::from("/opt/tools/bin/gcloud"));
        let dirs = |path: &str| -> Vec<PathBuf> { std::env::split_paths(&child_path(Some(OsStr::new(path)), &gcloud, Some(&home)).unwrap()).collect() };
        let started_by_the_desktop = dirs("/usr/bin:/bin:/usr/sbin:/sbin");
        assert_eq!(started_by_the_desktop[..5], ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/opt/tools/bin"].map(PathBuf::from));
        for place in ["/opt/homebrew/bin", "/usr/local/bin", "/home/frank/google-cloud-sdk/bin"] {
            assert!(started_by_the_desktop.contains(&PathBuf::from(place)), "{place}");
        }
        let from_a_terminal = dirs("/opt/homebrew/bin:/usr/bin:/opt/tools/bin");
        assert_eq!(from_a_terminal[..3], ["/opt/homebrew/bin", "/usr/bin", "/opt/tools/bin"].map(PathBuf::from), "the terminal's order stays");
        for dir in &from_a_terminal {
            assert_eq!(from_a_terminal.iter().filter(|other| *other == dir).count(), 1, "{} once", dir.display());
        }
        assert_eq!(child_path(None, &gcloud, Some(&home)), None, "without a PATH the system's own default stands");
    }

    #[cfg(unix)]
    #[test]
    fn a_gcloud_that_is_there_may_still_not_start() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let root = tempfile::tempdir().unwrap();
        let bound = Duration::from_secs(10);
        let good = script(root.path(), "good", "test \"$*\" = version && test \"$CLOUDSDK_CORE_DISABLE_FILE_LOGGING\" = 1 && printf 'Google Cloud SDK 596.0.1\\r\\nbq 2.1.43\\n'");
        assert_eq!(starts(&good, bound), Ok(Some("Google Cloud SDK 596.0.1".into())));
        let old_python = script(root.path(), "old", "echo 'ERROR: gcloud failed to load. You are running gcloud with Python 3.9.' >&2; echo 'more' >&2; exit 1");
        assert_eq!(starts(&old_python, bound), Err("gcloud failed to load. You are running gcloud with Python 3.9.".into()));
        let silent = script(root.path(), "silent", "exit 1");
        assert_eq!(starts(&silent, bound), Err(String::new()), "it fails without an error of its own");
        let not_a_program = root.path().join("gone");
        assert!(starts(&not_a_program, bound).is_err_and(|why| !why.is_empty()));
        let slow = script(root.path(), "slow", "sleep 5");
        assert_eq!(starts(&slow, Duration::from_millis(300)), Ok(None), "a slow one may still work");
        let _turn = Turn::take().unwrap();
        assert_eq!(starts(&old_python, bound), Ok(None), "gcloud is running something else, so it starts");
    }

    /// gcloud is a script that looks for its Python on `PATH`, for the default profile's folder as for a named one's.
    #[cfg(unix)]
    #[test]
    fn gcloud_finds_a_program_beside_it_that_lunports_path_does_not_have() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let root = tempfile::tempdir().unwrap();
        script(root.path(), "python-only-here", "echo loaded");
        let gcloud = script(root.path(), "gcloud", "python-only-here");
        for config_dir in [None, Some(root.path().join("acme"))] {
            let run_here = Run { config_dir: config_dir.clone(), ..quick(gcloud.clone(), &[], Duration::from_secs(10)) };
            let output = run(&run_here, &AtomicBool::new(false), &mut |_| {});
            assert_eq!(output.map(|output| output.stdout), Ok("loaded\n".into()), "{config_dir:?}");
        }
    }

    #[test]
    fn sentences() {
        assert_eq!(CliError::Failed { line: "boom".into() }.sentence("sign in"), "gcloud could not sign in: boom");
        assert_eq!(CliError::Failed { line: String::new() }.sentence("sign in"), "gcloud could not sign in.");
        assert_eq!(CliError::TimedOut { bound: Duration::from_secs(300) }.sentence("sign in"), "gcloud did not finish within 5 minutes.");
        assert_eq!(CliError::TimedOut { bound: Duration::from_secs(30) }.sentence("sign in"), "gcloud did not finish within 1 minute.");
        assert_eq!(CliError::Busy.sentence("sign in"), "Another gcloud action is still running.");
    }

    #[test]
    fn the_sign_in_page_is_read_from_gclouds_line() {
        assert_eq!(
            sign_in_url("    https://accounts.google.com/o/oauth2/auth?response_type=code&client_id=x"),
            Some("https://accounts.google.com/o/oauth2/auth?response_type=code&client_id=x".into())
        );
        assert_eq!(sign_in_url("Your browser has been opened to visit:"), None);
        assert_eq!(sign_in_url("https://example.com/not-google"), None);
    }

    #[cfg(unix)]
    fn quick(path: PathBuf, args: &[&str], bound: Duration) -> Run {
        Run { path, args: args.iter().map(|arg| arg.to_string()).collect(), bound, config_dir: None, env: &[] }
    }

    #[cfg(unix)]
    #[test]
    fn a_run_hands_over_its_arguments_lines_and_output_without_prompts() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let root = tempfile::tempdir().unwrap();
        let gcloud = script(root.path(), "gcloud", r#"echo "args:$1|$2"; echo "prompts:$CLOUDSDK_CORE_DISABLE_PROMPTS" >&2; echo "  https://accounts.google.com/o/oauth2/auth?x=1" >&2; read line; echo "stdin:$line""#);
        let mut seen = vec![];
        let output = run(&quick(gcloud, &["auth", "frank@example.com"], Duration::from_secs(10)), &AtomicBool::new(false), &mut |line| seen.push(line.to_string())).unwrap();
        assert_eq!(output.stdout, "args:auth|frank@example.com\nstdin:\n", "stdin is closed, so read gets nothing");
        assert_eq!(seen, ["prompts:1", "  https://accounts.google.com/o/oauth2/auth?x=1"]);
        assert_eq!(seen.iter().find_map(|line| sign_in_url(line)).as_deref(), Some("https://accounts.google.com/o/oauth2/auth?x=1"));
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_run_says_gclouds_error_and_a_slow_or_cancelled_one_is_killed() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let root = tempfile::tempdir().unwrap();
        let failing = script(root.path(), "failing", "echo 'ERROR: (gcloud.auth.login) There was a problem.' >&2; exit 1");
        assert_eq!(run(&quick(failing, &[], Duration::from_secs(10)), &AtomicBool::new(false), &mut |_| {}), Err(CliError::Failed { line: "(gcloud.auth.login) There was a problem.".into() }));

        let slow = script(root.path(), "slow", "sleep 5");
        let started = Instant::now();
        assert_eq!(run(&quick(slow.clone(), &[], Duration::from_millis(300)), &AtomicBool::new(false), &mut |_| {}), Err(CliError::TimedOut { bound: Duration::from_millis(300) }));
        assert!(started.elapsed() < Duration::from_secs(3), "killed, not waited for");

        let cancel = AtomicBool::new(true);
        assert_eq!(run(&quick(slow, &[], Duration::from_secs(10)), &cancel, &mut |_| {}), Err(CliError::Cancelled));
    }

    #[cfg(unix)]
    #[test]
    fn one_run_at_a_time() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let root = tempfile::tempdir().unwrap();
        let slow = script(root.path(), "slow", "sleep 1");
        let first = std::thread::spawn(move || run(&quick(slow, &[], Duration::from_secs(10)), &AtomicBool::new(false), &mut |_| {}));
        let started = Instant::now();
        while !RUNNING.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let quick_one = script(root.path(), "quick", "exit 0");
        assert_eq!(run(&quick(quick_one.clone(), &[], Duration::from_secs(10)), &AtomicBool::new(false), &mut |_| {}), Err(CliError::Busy));
        assert!(first.join().unwrap().is_ok());
        assert!(run(&quick(quick_one, &[], Duration::from_secs(10)), &AtomicBool::new(false), &mut |_| {}).is_ok(), "the turn is given back");
    }
}
