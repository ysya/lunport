//! The native workspace and its private, windowless Tauri updater process.
use crate::app_profile::CURRENT;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;
use tauri::Manager;
use tauri_plugin_updater::UpdaterExt;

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
}

impl Worker {
    fn start(request: Request) -> Result<(Self, Reply), String> {
        allowed()?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut command = Command::new(exe);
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
        send(
            &request,
            child.stdin.as_mut().expect("requested piped stdin"),
        )?;
        let output = BufReader::new(child.stdout.take().expect("requested piped stdout"));
        let mut worker = Self {
            child: Some(child),
            output,
        };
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
        static EXIT_PIPE: std::sync::OnceLock<ChildStdin> = std::sync::OnceLock::new();
        let mut input = self
            .0
            .child
            .as_mut()
            .and_then(|child| child.stdin.take())
            .ok_or("The update service is no longer available.")?;
        send(&Request::Install, &mut input)?;
        EXIT_PIPE
            .set(input)
            .map_err(|_| "Another installer is already waiting.")?;
        // The installer owns the remainder of the lifecycle, including relaunch.
        self.0.child.take();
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

async fn verified_download(
    update: &tauri_plugin_updater::Update,
    expected: &str,
) -> Result<Vec<u8>, String> {
    if update.version != expected {
        return Err("The update changed. Check for updates again.".into());
    }
    update
        .download(|_, _| {}, || {})
        .await
        .map_err(|_| "The update could not be downloaded and verified.".to_string())
}

async fn serve(app: &tauri::AppHandle) -> Result<(), String> {
    let mut input = std::io::stdin().lock();
    let request: Request = read(&mut input)?;
    let (channel, expected) = match request {
        Request::Check(channel) => (channel, None),
        Request::Stage(channel, expected) => (channel, Some(expected)),
        Request::Install => return Err("An update must be selected and verified first.".into()),
    };
    let mut builder = app.updater_builder().timeout(Duration::from_secs(90));
    if channel == Channel::Beta {
        builder = builder
            .endpoints(crate::updater_channel::beta_endpoints().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let update = builder
        .build()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|_| "Could not check the selected update channel.".to_string())?;
    let Some(update) = update else {
        return send(&Reply::Current, std::io::stdout());
    };
    let Some(expected) = expected else {
        let notes = update
            .body
            .as_deref()
            .unwrap_or_default()
            .chars()
            .take(8192)
            .collect();
        return send(
            &Reply::Available(Offer {
                version: update.version,
                notes,
            }),
            std::io::stdout(),
        );
    };
    let bytes = verified_download(&update, &expected).await?;
    send(&Reply::Staged, std::io::stdout())?;
    wait_for_install(&mut input)?;
    if update.install(&bytes).is_err() {
        // The old workspace was already closed when it handed the installer this request.
        let exe = tauri::process::current_binary(&app.env()).map_err(|e| e.to_string())?;
        Command::new(exe)
            .env("LUNPORT_NATIVE_UPDATE_FAILED", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    tauri::process::restart(&app.env())
}

/// Dispatch before constructing either UI event loop. The installer relaunches with normal arguments.
pub fn dispatch() -> Option<Result<(), String>> {
    if std::env::var_os(MODE).as_deref() != Some(std::ffi::OsStr::new("1")) {
        return None;
    }
    std::env::remove_var(MODE);
    Some(run())
}

fn run() -> Result<(), String> {
    allowed()?;
    let mut context = crate::embedded_context();
    CURRENT.verify_tauri_config(context.config())?;
    context.config_mut().app.windows.clear();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            let handle = app.handle().clone();
            std::thread::Builder::new()
                .name("native-updater".into())
                .spawn(move || {
                    if let Err(reason) = tauri::async_runtime::block_on(serve(&handle)) {
                        let _ = send(&Reply::Failed(reason), std::io::stdout());
                    }
                    handle.exit(0);
                })?;
            Ok(())
        })
        .build(context)
        .map_err(|_| "Could not initialize the update service.".to_string())?;
    app.run(|_, _| {});
    Ok(())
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
