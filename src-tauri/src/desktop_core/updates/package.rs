use reqwest::Url;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
pub(super) mod windows;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Package {
    MacApp,
    AppImage,
    Deb,
    Rpm,
    Msi,
    Nsis,
}

impl Package {
    pub(super) fn installed() -> Result<Self, String> {
        match (std::env::consts::OS, option_env!("LUNPORT_PACKAGE_KIND")) {
            ("macos", Some("mac-app")) => Ok(Self::MacApp),
            ("linux", Some("appimage")) => Ok(Self::AppImage),
            ("linux", Some("deb")) => Ok(Self::Deb),
            ("linux", Some("rpm")) => Ok(Self::Rpm),
            ("windows", Some("msi")) => Ok(Self::Msi),
            ("windows", Some("nsis")) => Ok(Self::Nsis),
            _ => Err("This installation is not packaged for automatic updates.".into()),
        }
    }

    fn manifest_kind(self) -> &'static str {
        match self {
            Self::MacApp => "app",
            Self::AppImage => "appimage",
            Self::Deb => "deb",
            Self::Rpm => "rpm",
            Self::Msi => "msi",
            Self::Nsis => "nsis",
        }
    }

    pub(super) fn targets(self, arch: &str) -> Vec<String> {
        let os = match self {
            Self::MacApp => "darwin",
            Self::AppImage | Self::Deb | Self::Rpm => "linux",
            Self::Msi | Self::Nsis => "windows",
        };
        let generic = format!("{os}-{arch}");
        let mut aliases = vec![format!("{generic}-{}", self.manifest_kind()), generic];
        if self == Self::MacApp {
            aliases.extend(["darwin-universal-app".into(), "darwin-universal".into()]);
        }
        aliases
    }

    pub(super) fn matches_url(self, url: &Url) -> bool {
        let suffix = match self {
            Self::MacApp => ".app.tar.gz",
            Self::AppImage => ".appimage",
            Self::Deb => ".deb",
            Self::Rpm => ".rpm",
            Self::Msi => ".msi",
            Self::Nsis => ".exe",
        };
        url.path().to_ascii_lowercase().ends_with(suffix)
    }

    pub(super) fn matches_payload(self, bytes: &[u8]) -> bool {
        match self {
            Self::MacApp => bytes.starts_with(b"\x1f\x8b\x08"),
            Self::AppImage => bytes.starts_with(b"\x7fELF") && bytes.get(8..11) == Some(b"AI\x02"),
            Self::Deb => bytes.starts_with(b"!<arch>\ndebian-binary"),
            Self::Rpm => bytes.starts_with(b"\xed\xab\xee\xdb"),
            Self::Msi => bytes.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
            Self::Nsis => bytes.starts_with(b"MZ"),
        }
    }
}

/// The installed application path is independent of the updater process's own executable.
pub(super) struct Installation {
    #[cfg(not(target_os = "macos"))]
    package: Package,
    executable: PathBuf,
}

impl Installation {
    pub(super) fn locate(package: Package) -> io::Result<Self> {
        #[cfg(windows)]
        let executable = windows::installed_executable()?;
        #[cfg(not(windows))]
        let executable = std::env::current_exe()?.canonicalize()?;
        #[cfg(target_os = "linux")]
        let executable = if package == Package::AppImage {
            linux::appimage_executable(&executable)?
        } else {
            executable
        };
        #[cfg(target_os = "macos")]
        {
            let _ = package;
            macos::bundle_of(&executable)?;
        }
        Ok(Self {
            #[cfg(not(target_os = "macos"))]
            package,
            executable,
        })
    }

    pub(super) fn install_and_restart(&self, bytes: &[u8], version: &str) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        return macos::install(self, bytes, version);
        #[cfg(target_os = "linux")]
        {
            let _ = version;
            linux::install(self, bytes)
        }
        #[cfg(windows)]
        {
            let _ = version;
            windows::install(self, bytes)?;
            self.restart(false)
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = (bytes, version);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unsupported installation",
            ))
        }
    }

    pub(super) fn restart(&self, failed: bool) -> io::Result<()> {
        let mut command = silent_command(&self.executable);
        if failed {
            command.env("LUNPORT_NATIVE_UPDATE_FAILED", "1");
        } else {
            command.env_remove("LUNPORT_NATIVE_UPDATE_FAILED");
        }
        #[cfg(windows)]
        windows::set_relaunch_cleanup(&mut command);
        #[cfg(target_os = "linux")]
        if self.package == Package::AppImage {
            for key in ["APPIMAGE", "APPDIR", "ARGV0", "OWD"] {
                command.env_remove(key);
            }
        }
        command.spawn().map(|_| ())
    }
}

fn silent_command(executable: impl AsRef<Path>) -> Command {
    let mut command = Command::new(executable.as_ref());
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}
