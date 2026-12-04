use super::{Installation, Package};
use crate::app_profile::CURRENT;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tempfile::TempDir;
use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

const EXECUTABLE: &str = "LUNPORT_NATIVE_UPDATE_EXECUTABLE";
const CLEANUP: &str = "LUNPORT_NATIVE_UPDATE_CLEANUP";
const TEMP_PREFIX: &str = ".lunport-update-worker-";
const WORKER_NAME: &str = "worker.exe";

pub(in super::super) fn stage_command(executable: &Path) -> io::Result<(Command, TempDir)> {
    // A process running the installed executable would pin that file until it exited.
    // Run the staging process from a private copy so MSI and NSIS can update the original.
    let dir = tempfile::Builder::new().prefix(TEMP_PREFIX).tempdir()?;
    let worker = dir.path().join(WORKER_NAME);
    fs::copy(executable, &worker)?;
    let mut command = Command::new(worker);
    command.env(EXECUTABLE, executable).env_remove(CLEANUP);
    Ok((command, dir))
}

pub(super) fn installed_executable() -> io::Result<PathBuf> {
    let path = match std::env::var_os(EXECUTABLE) {
        Some(path) => PathBuf::from(path),
        None => std::env::current_exe()?,
    };
    let expected = format!("{}.exe", CURRENT.identity().main_binary);
    if !path.is_absolute()
        || !path
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.eq_ignore_ascii_case(&expected))
    {
        return Err(io::Error::other(
            "Could not locate the installed executable",
        ));
    }
    Ok(path)
}

pub(super) fn set_relaunch_cleanup(command: &mut Command) {
    command.env_remove(EXECUTABLE);
    if let Ok(worker) = std::env::current_exe() {
        command.env(CLEANUP, worker);
    }
}

pub(in super::super) fn clean_previous_worker() {
    let Some(path) = std::env::var_os(CLEANUP).map(PathBuf::from) else {
        return;
    };
    std::env::remove_var(CLEANUP);
    let Some(dir) = path.parent().map(Path::to_path_buf) else {
        return;
    };
    if path.file_name() != Some(OsStr::new(WORKER_NAME))
        || !dir
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.starts_with(TEMP_PREFIX))
        || dir.parent() != Some(std::env::temp_dir().as_path())
        || !fs::symlink_metadata(&dir).is_ok_and(|meta| real_directory(&meta))
    {
        return;
    }

    std::thread::spawn(move || {
        // The relaunched app can begin running before the worker image has been unmapped.
        for _ in 0..20 {
            match fs::remove_file(&path) {
                Ok(()) => {
                    let _ = fs::remove_dir(dir);
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => break,
                Err(_) => std::thread::sleep(Duration::from_millis(250)),
            }
        }
    });
}

fn real_directory(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
}

pub(super) fn install(installed: &Installation, bytes: &[u8]) -> io::Result<()> {
    let staging = tempfile::Builder::new()
        .prefix(".lunport-update-")
        .tempdir()?;
    let (executable, parameters) = match installed.package {
        Package::Msi => {
            let path = staging.path().join("update.msi");
            fs::write(&path, bytes)?;
            let mut params = OsString::from("/i \"");
            params.push(path.as_os_str());
            params.push("\" /passive /norestart");
            (system_directory()?.join("msiexec.exe"), params)
        }
        Package::Nsis => {
            let path = staging.path().join("update.exe");
            fs::write(&path, bytes)?;
            (path, OsString::from("/P /UPDATE"))
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported Windows installer",
            ))
        }
    };
    let result = run_installer(&executable, &parameters, staging.path())?;
    match (installed.package, result) {
        (_, 0) | (Package::Msi, 3010) => Ok(()),
        _ => Err(io::Error::other(format!(
            "The installer exited with status {result}"
        ))),
    }
}

fn system_directory() -> io::Result<PathBuf> {
    let mut path = [0u16; 32768];
    let count = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if count == 0 || count >= path.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&path[..count])))
}

fn run_installer(executable: &Path, parameters: &OsStr, directory: &Path) -> io::Result<u32> {
    let wide = |value: &OsStr| value.encode_wide().chain(Some(0)).collect::<Vec<_>>();
    let executable = wide(executable.as_os_str());
    let parameters = wide(parameters);
    let directory = wide(directory.as_os_str());
    let mut details = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpFile: executable.as_ptr(),
        lpParameters: parameters.as_ptr(),
        lpDirectory: directory.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // The shell can show consent for installers whose manifests require elevation.
    if unsafe { ShellExecuteExW(&mut details) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if details.hProcess.is_null() {
        return Err(io::Error::other(
            "The shell did not return an installer process",
        ));
    }
    let mut code = 0;
    let result = unsafe {
        if WaitForSingleObject(details.hProcess, INFINITE) == WAIT_OBJECT_0
            && GetExitCodeProcess(details.hProcess, &mut code) != 0
        {
            Ok(code)
        } else {
            Err(io::Error::last_os_error())
        }
    };
    unsafe { CloseHandle(details.hProcess) };
    result
}
