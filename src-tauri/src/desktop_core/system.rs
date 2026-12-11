//! The public menu data shared by the desktop event loops.
use super::DesktopCore;
pub use crate::tray::RecordTrayItem;

impl DesktopCore {
    pub fn tray_hosts(&self) -> Result<Vec<RecordTrayItem>, String> {
        self.with_env(|env| {
            let state = crate::sync::record_runtime::snapshot(env)?.0;
            crate::tray::tray_record_items(&state)
                .map_err(|e| crate::error::AppError::Other(e.to_string()))
        })
        .map_err(|e| e.to_string())
    }
    pub fn check_tray_host(&self, id: &str) -> Result<String, String> {
        self.with_env(|env| {
            let state = crate::sync::record_runtime::snapshot(env)?.0;
            crate::tray::record_connect_id(&state, id)
        })
        .map_err(|e| e.to_string())
    }
}

pub fn tray_image() -> (Vec<u8>, u32, u32) {
    #[cfg(target_os = "macos")]
    let bytes = include_bytes!("../../icons/tray.png");
    #[cfg(not(target_os = "macos"))]
    let bytes = include_bytes!("../../icons/32x32.png");

    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16 | png::Transformations::ALPHA);
    let mut reader = decoder.read_info().expect("bundled tray icon header");
    let mut rgba = vec![0; reader.output_buffer_size().expect("bundled tray icon size")];
    let frame = reader.next_frame(&mut rgba).expect("bundled tray icon pixels");
    rgba.truncate(frame.buffer_size());
    if frame.color_type == png::ColorType::GrayscaleAlpha {
        rgba = rgba.chunks_exact(2).flat_map(|pixel| [pixel[0], pixel[0], pixel[0], pixel[1]]).collect();
    }
    (rgba, frame.width, frame.height)
}

/// Read or change the login item shared with installations of the same profile.
pub fn launch_at_login(desired: Option<bool>) -> Result<bool, String> {
    let profile = crate::app_profile::CURRENT;
    if !profile.allows_os_integrations() {
        return Err("Launch at login is available in the production profile.".into());
    }
    let exe = crate::process::current_launch_path().map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    let exe = exe.canonicalize().map_err(|e| e.to_string())?;
    let mut builder = auto_launch::AutoLaunchBuilder::new();
    builder.set_app_name(profile.autostart_name());
    builder.set_app_path(
        exe.to_str()
            .ok_or("The login item requires a UTF-8 installation path.")?,
    );
    #[cfg(target_os = "macos")]
    builder.set_use_launch_agent(true);
    let item = builder.build().map_err(|e| e.to_string())?;
    let current = item.is_enabled().map_err(|e| e.to_string())?;
    match desired {
        Some(true) if !current => item.enable().map_err(|e| e.to_string())?,
        Some(false) if current => item.disable().map_err(|e| e.to_string())?,
        _ => return Ok(current),
    }
    item.is_enabled().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn development_never_creates_a_login_item() {
        if !crate::app_profile::CURRENT.allows_os_integrations() {
            assert!(super::launch_at_login(Some(true)).is_err());
        }
    }
}

pub fn read_settings_export(path: &std::path::Path) -> Result<String, String> {
    crate::settings_io::read_settings_export(path).map_err(|e| e.to_string())
}

impl DesktopCore {
    pub fn save_settings_export(
        &self,
        json: &str,
        target: super::library_files::ExportTarget,
    ) -> Result<(), String> {
        self.save_reviewed_json(json, target)
    }
}

pub fn diagnostics_directory() -> Result<std::path::PathBuf, String> {
    crate::diagnostics::directory().map_err(|e| e.to_string())
}

pub use crate::connect::{TerminalInfo, detect_terminals};

impl DesktopCore {
    pub fn open_external_terminal(
        &self,
        host_id: &str,
        terminal: Option<&str>,
        new_tab: bool,
    ) -> Result<(), String> {
        // The terminal runs `lunport connect` for this host: the person asked for it here, so it is not asked about again. Noted
        // before the terminal opens, which may connect at once.
        self.admissions.launched(host_id, std::time::Instant::now());
        let launched = self.with_env(|env| {
            crate::sync::record_commands::launch_saved_host(env, host_id, terminal, new_tab)
        });
        if launched.is_err() {
            self.admissions.forget_launch(host_id);
        }
        launched.map_err(|e| e.to_string())
    }
}

pub use crate::known_hosts::KnownHostEntry;

pub fn openssh_identities() -> Result<Vec<KnownHostEntry>, String> {
    crate::known_hosts::known_hosts_list().map_err(|e| e.to_string())
}

pub fn forget_openssh_identity(row: KnownHostEntry) -> Result<(), String> {
    crate::known_hosts::known_hosts_remove(
        vec![row.line_index],
        vec![row.hosts],
        Some(vec![row.line_hash]),
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}
