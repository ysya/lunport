use super::{silent_command, Installation, Package};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub(super) fn appimage_executable(mounted: &Path) -> io::Result<PathBuf> {
    let appimage = std::env::var_os("APPIMAGE").map(PathBuf::from);
    let appdir = std::env::var_os("APPDIR").map(PathBuf::from);
    match (appimage, appdir) {
        (Some(appimage), Some(appdir)) if appimage.is_absolute() && appdir.is_absolute() => {
            let appimage = appimage.canonicalize()?;
            let mut header = [0; 11];
            File::open(&appimage)?.read_exact(&mut header)?;
            if mounted.starts_with(appdir.canonicalize()?)
                && Package::AppImage.matches_payload(&header)
            {
                return Ok(appimage);
            }
        }
        _ => {}
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "Could not locate the running AppImage",
    ))
}

pub(super) fn install(installed: &Installation, bytes: &[u8]) -> io::Result<()> {
    match installed.package {
        Package::AppImage => {
            replace_appimage(&installed.executable, bytes, || installed.restart(false))
        }
        Package::Deb | Package::Rpm => {
            install_package(installed.package, bytes)?;
            installed.restart(false)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unsupported Linux package",
        )),
    }
}

fn replace_appimage(
    appimage: &Path,
    bytes: &[u8],
    launch: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let parent = appimage
        .parent()
        .ok_or_else(|| io::Error::other("Missing AppImage directory"))?;
    let scratch = tempfile::Builder::new()
        .prefix(".lunport-update-")
        .tempdir_in(parent)?;
    let backup = scratch.path().join("previous.AppImage");
    let replacement = scratch.path().join("replacement.AppImage");
    let mut file = File::create(&replacement)?;
    file.write_all(bytes)?;
    file.set_permissions(fs::metadata(appimage)?.permissions())?;
    file.sync_all()?;
    fs::hard_link(appimage, &backup)?;
    fs::rename(&replacement, appimage)?;
    if let Err(error) = launch() {
        if fs::rename(&backup, appimage).is_err() {
            // Preserve the previous image for recovery if the filesystem changed mid-update.
            let _ = scratch.keep();
        }
        return Err(error);
    }
    Ok(())
}

fn install_package(package: Package, bytes: &[u8]) -> io::Result<()> {
    let (manager, arguments, name): (_, &[_], _) = match package {
        // apt/dnf are unnecessary: this is an update to an already installed package.
        Package::Deb => (
            "/usr/bin/dpkg",
            &["--refuse-downgrade", "-i"],
            "lunport.deb",
        ),
        Package::Rpm => ("/usr/bin/rpm", &["-U"], "lunport.rpm"),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported Linux package",
            ))
        }
    };
    let staging = tempfile::Builder::new()
        .prefix(".lunport-update-")
        .tempdir()?;
    let path = staging.path().join(name);
    fs::write(&path, bytes)?;
    let mut installer = if unsafe { libc::geteuid() } == 0 {
        silent_command(manager)
    } else {
        let mut pkexec = silent_command("/usr/bin/pkexec");
        pkexec.arg(manager);
        pkexec
    };
    installer.args(arguments).arg(&path);
    if installer.status()?.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            "The package manager did not complete the update",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appimage_remains_launchable_on_failed_replacement_start() {
        let dir = tempfile::tempdir().unwrap();
        let appimage = dir.path().join("lunport.AppImage");
        fs::write(&appimage, b"previous").unwrap();
        assert!(replace_appimage(&appimage, b"replacement", || {
            assert_eq!(fs::read(&appimage)?, b"replacement");
            Err(io::Error::other("startup failed"))
        })
        .is_err());
        assert_eq!(fs::read(&appimage).unwrap(), b"previous");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
