//! The native desktop and its private update process.
use crate::app_profile::CURRENT;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

mod feed;
mod package;
use package::{Installation, Package};

const MODE: &str = "LUNPORT_NATIVE_UPDATE_SERVICE";
const MESSAGE_LIMIT: u64 = 128 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Stable,
    Beta,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Offer {
    pub version: String,
    pub notes: String,
}

#[derive(Deserialize, Serialize)]
enum Request {
    Check(Channel),
    Stage(Channel, String),
    Install,
}

#[derive(Deserialize, Serialize)]
enum Reply {
    Current,
    Available(Offer),
    Staged,
    Failed(String),
}

fn read<T: DeserializeOwned>(input: &mut impl BufRead) -> Result<T, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    input
        .take(MESSAGE_LIMIT + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MESSAGE_LIMIT || bytes.last() != Some(&b'\n') {
        return Err("The update session closed or sent an oversized message.".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "Invalid update session message.".into())
}

fn send(value: &impl Serialize, mut out: impl Write) -> Result<(), String> {
    serde_json::to_writer(&mut out, value).map_err(|e| e.to_string())?;
    out.write_all(b"\n")
        .and_then(|_| out.flush())
        .map_err(|e| e.to_string())
}

struct Worker {
    child: Option<Child>,
    output: BufReader<ChildStdout>,
    #[cfg(windows)]
    staging_worker: Option<tempfile::TempDir>,
}

impl Worker {
    fn start(request: Request) -> Result<(Self, Reply), String> {
        allowed()?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        #[cfg(not(windows))]
        let mut command = Command::new(exe);
        #[cfg(windows)]
        let (mut command, staging_worker) = if matches!(request, Request::Stage(..)) {
            let (command, copy) = package::windows::stage_command(&exe)
                .map_err(|_| "Could not prepare the update service.")?;
            (command, Some(copy))
        } else {
            (Command::new(exe), None)
        };
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let mut child = command
            .env_remove("LUNPORT_NATIVE_UPDATE_FAILED")
            .env(MODE, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Could not start the update service.".to_string())?;
        let output = BufReader::new(child.stdout.take().expect("requested piped stdout"));
        let mut worker = Self {
            child: Some(child),
            output,
            #[cfg(windows)]
            staging_worker,
        };
        send(
            &request,
            worker
                .child
                .as_mut()
                .and_then(|child| child.stdin.as_mut())
                .expect("requested piped stdin"),
        )?;
        let reply = read(&mut worker.output)?;
        match reply {
            Reply::Failed(reason) => Err(reason),
            reply => Ok((worker, reply)),
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub fn check(channel: Channel) -> Result<Option<Offer>, String> {
    match Worker::start(Request::Check(channel))?.1 {
        Reply::Available(offer) => Ok(Some(offer)),
        Reply::Current => Ok(None),
        _ => Err("Unexpected response while checking for updates.".into()),
    }
}

pub struct Staged(Worker);

impl Staged {
    pub fn download(channel: Channel, version: String) -> Result<Self, String> {
        let (worker, reply) = Worker::start(Request::Stage(channel, version))?;
        match reply {
            Reply::Staged => Ok(Self(worker)),
            _ => Err("The selected update is no longer available.".into()),
        }
    }

    /// Called only after the person chose installation and the desktop is quitting.
    pub fn install_on_exit(mut self) -> Result<(), String> {
        // EOF on this pipe tells the installer the old process has actually exited.
        // Statics outlive GPUI shutdown, including the workspace lock and loaded executable.
        static EXIT_PIPE: Mutex<Option<ChildStdin>> = Mutex::new(None);
        let mut exit_pipe = EXIT_PIPE
            .lock()
            .map_err(|_| "The installer exit pipe could not be reserved.")?;
        if exit_pipe.is_some() {
            return Err("Another installer is already waiting.".into());
        }
        let mut input = self
            .0
            .child
            .as_mut()
            .and_then(|child| child.stdin.take())
            .ok_or("The update service is no longer available.")?;
        send(&Request::Install, &mut input)?;
        *exit_pipe = Some(input);
        // The installer owns the remainder of the lifecycle, including relaunch.
        self.0.child.take();
        #[cfg(windows)]
        if let Some(dir) = self.0.staging_worker.take() {
            let _ = dir.keep();
        }
        Ok(())
    }
}

fn allowed() -> Result<(), String> {
    if CURRENT.allows_os_integrations() {
        Ok(())
    } else {
        Err("Software updates are disabled in the Development profile.".into())
    }
}

fn wait_for_install(input: &mut impl BufRead) -> Result<(), String> {
    if matches!(read::<Request>(input)?, Request::Install)
        && input.fill_buf().map_err(|e| e.to_string())?.is_empty()
    {
        Ok(())
    } else {
        Err("Installation was not confirmed.".into())
    }
}

fn serve() -> Result<(), String> {
    let mut input = std::io::stdin().lock();
    let request: Request = read(&mut input)?;
    let (channel, expected) = match request {
        Request::Check(channel) => (channel, None),
        Request::Stage(channel, expected) => (channel, Some(expected)),
        Request::Install => return Err("An update must be selected and verified first.".into()),
    };
    let package = Package::installed()?;
    let client = feed::client()?;
    let current = semver::Version::parse(env!("CARGO_PKG_VERSION"))
        .map_err(|_| "The installed application has an invalid version.")?;
    let update = feed::lookup(
        &client,
        &feed::endpoints(channel),
        &current,
        package,
        std::env::consts::ARCH,
        channel,
    )?;
    let Some(update) = update else {
        return send(&Reply::Current, std::io::stdout());
    };
    let Some(expected) = expected else {
        return send(&Reply::Available(update.offer), std::io::stdout());
    };
    let installation =
        Installation::locate(package).map_err(|_| "Could not locate the installed application.")?;
    let bytes = feed::verified_download(&client, &update, &expected, package)?;
    send(&Reply::Staged, std::io::stdout())?;
    wait_for_install(&mut input)?;
    if installation
        .install_and_restart(&bytes, &update.offer.version)
        .is_err()
    {
        // The old workspace was already closed when it handed the installer this request.
        installation.restart(true).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Dispatch before constructing the UI event loop in the updater process.
pub fn dispatch() -> Option<Result<(), String>> {
    if std::env::var_os(MODE).as_deref() != Some(std::ffi::OsStr::new("1")) {
        #[cfg(windows)]
        if CURRENT.allows_os_integrations() {
            package::windows::clean_previous_worker();
        }
        return None;
    }
    std::env::remove_var(MODE);
    Some(allowed().and_then(|()| {
        if let Err(reason) = serve() {
            let _ = send(&Reply::Failed(reason), std::io::stdout());
        }
        Ok(())
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn installation_needs_a_distinct_confirmation_and_the_departing_owner() {
        let mut command = Vec::new();
        send(&Request::Install, &mut command).unwrap();
        assert!(wait_for_install(&mut command.as_slice()).is_ok());
        assert!(wait_for_install(&mut &b""[..]).is_err());
        let mut unexpected = Vec::new();
        send(&Request::Check(Channel::Stable), &mut unexpected).unwrap();
        assert!(wait_for_install(&mut unexpected.as_slice()).is_err());
        command.extend(unexpected);
        assert!(wait_for_install(&mut command.as_slice()).is_err());
    }

    #[test]
    fn consent_cannot_install_while_the_owner_still_holds_the_pipe() {
        use std::sync::mpsc::{channel, RecvTimeoutError};
        use std::time::Duration;

        let (input, mut owner) = std::io::pipe().unwrap();
        let (finished, result) = channel();
        let worker = std::thread::spawn(move || {
            finished
                .send(wait_for_install(&mut BufReader::new(input)))
                .unwrap();
        });
        send(&Request::Install, &mut owner).unwrap();
        assert!(matches!(
            result.recv_timeout(Duration::from_millis(100)),
            Err(RecvTimeoutError::Timeout)
        ));
        drop(owner);
        assert!(result.recv_timeout(Duration::from_secs(2)).unwrap().is_ok());
        worker.join().unwrap();
    }

    #[test]
    fn closed_and_oversized_replies_never_authorize_installation() {
        assert!(read::<Request>(&mut &b"\"Install\""[..]).is_err());
        assert!(read::<Request>(&mut vec![b' '; MESSAGE_LIMIT as usize + 1].as_slice()).is_err());
        let mut bytes = Vec::new();
        send(&Request::Stage(Channel::Beta, "2.2.1".into()), &mut bytes).unwrap();
        assert!(
            matches!(read(&mut bytes.as_slice()).unwrap(), Request::Stage(Channel::Beta, v) if v == "2.2.1")
        );
    }
}

#[cfg(test)]
mod signed_tests;
