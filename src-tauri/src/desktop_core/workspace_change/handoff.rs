//! A private one-shot child waits for the parent's exit before opening the normal desktop again.
use std::{
    io::{Read, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

const MODE: &str = "LUNPORT_NATIVE_WORKSPACE_RESTART";
const READY: u8 = b'R';
const OPEN: u8 = b'O';

fn prepare(command: &mut Command) {
    command.env_remove(crate::START_HIDDEN_ENV);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
}

fn wait_for_exit(input: &mut impl Read) -> Result<bool, String> {
    let mut byte = [0];
    if input.read(&mut byte).map_err(|e| e.to_string())? == 0 {
        return Ok(false);
    }
    if byte != [OPEN] || input.read(&mut byte).map_err(|e| e.to_string())? != 0 {
        return Err("Invalid workspace restart request.".into());
    }
    Ok(true)
}

pub fn dispatch() -> Option<Result<(), String>> {
    if std::env::var_os(MODE).as_deref() != Some(std::ffi::OsStr::new("1")) {
        return None;
    }
    std::env::remove_var(MODE);
    Some((|| {
        let binary =
            tauri::process::current_binary(&tauri::Env::default()).map_err(|e| e.to_string())?;
        if !binary.is_absolute() || !binary.is_file() {
            return Err("Cannot locate the desktop executable.".into());
        }
        let mut command = Command::new(binary);
        prepare(&mut command);
        if std::env::args_os()
            .nth(1)
            .is_some_and(|arg| arg == "--host")
        {
            command.arg("--host");
        }
        let mut out = std::io::stdout().lock();
        out.write_all(&[READY])
            .and_then(|_| out.flush())
            .map_err(|e| e.to_string())?;
        if wait_for_exit(&mut std::io::stdin().lock())? {
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    })())
}

pub(super) struct Handoff {
    child: Option<Child>,
    pipe: Option<ChildStdin>,
}

impl Handoff {
    pub(super) fn start() -> Result<Self, String> {
        let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        prepare(&mut command);
        if std::env::args_os()
            .nth(1)
            .is_some_and(|arg| arg == "--host")
        {
            command.arg("--host");
        }
        command.env(MODE, "1");
        Self::spawn(command)
    }

    fn spawn(mut command: Command) -> Result<Self, String> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut output = child.stdout.take().expect("piped output");
        let pipe = child.stdin.take().expect("piped input");
        let handoff = Self {
            child: Some(child),
            pipe: Some(pipe),
        };
        let (send, recv) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("workspace-restart-ready".into())
            .spawn(move || {
                let mut byte = [0];
                let _ = send.send(output.read_exact(&mut byte).is_ok() && byte == [READY]);
            })
            .map_err(|e| e.to_string())?;
        if recv.recv_timeout(Duration::from_secs(10)) != Ok(true) {
            return Err("The desktop restart helper could not start. The current library is still selected.".into());
        }
        Ok(handoff)
    }

    pub(super) fn arm(&mut self) -> Result<(), String> {
        self.pipe
            .as_mut()
            .expect("attached input")
            .write_all(&[OPEN])
            .map_err(|e| e.to_string())
    }

    pub(super) fn detach(mut self) -> ChildStdin {
        self.child.take();
        self.pipe.take().expect("attached input")
    }
}

impl Drop for Handoff {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Keep the input open until this canceled helper can no longer launch the desktop.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::{BufRead, BufReader},
        path::PathBuf,
    };
    const CHILD_ROOT: &str = "LUNPORT_TEST_RESTART_LOCK_ROOT";

    #[test]
    fn the_helper_waits_for_approval_and_exit_before_opening_the_owner_lock() {
        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            let root = PathBuf::from(root);
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(root.join("owner"))
                .unwrap();
            assert!(matches!(
                file.try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));
            let mut out = std::io::stdout().lock();
            writeln!(out, "fixture helper ready").unwrap();
            out.flush().unwrap();
            if wait_for_exit(&mut std::io::stdin().lock()).unwrap() {
                file.try_lock().unwrap();
                fs::write(root.join("opened"), b"opened").unwrap();
            }
            return;
        }
        for confirmed in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let lock = fs::File::create(root.path().join("owner")).unwrap();
            lock.try_lock().unwrap();
            let mut child = Command::new(std::env::current_exe().unwrap())
                .arg("--exact").arg("desktop_core::workspace_change::handoff::tests::the_helper_waits_for_approval_and_exit_before_opening_the_owner_lock")
                .arg("--nocapture").env(CHILD_ROOT, root.path()).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
            let mut input = child.stdin.take().unwrap();
            let mut out = BufReader::new(child.stdout.take().unwrap());
            loop {
                let mut line = String::new();
                assert_ne!(
                    out.read_line(&mut line).unwrap(),
                    0,
                    "fixture child exited before the previous owner released the lock"
                );
                if line.trim_end().ends_with("fixture helper ready") {
                    break;
                }
            }
            if confirmed {
                input.write_all(&[OPEN]).unwrap();
            }
            assert!(child.try_wait().unwrap().is_none());
            assert!(!root.path().join("opened").exists());
            drop(lock);
            drop(input);
            assert!(child.wait().unwrap().success());
            assert_eq!(root.path().join("opened").exists(), confirmed);
        }
        assert!(wait_for_exit(&mut &[OPEN, OPEN][..]).is_err());
    }
}
