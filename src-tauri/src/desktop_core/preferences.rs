//! The profile owner's local window preferences and first-launch WebView import.
use super::DesktopCore;
use std::io::Read;
use std::path::Path;
use std::process::Stdio;

mod webview;
pub use webview::{
    read_legacy_window_preferences, smoke_legacy_window_preferences, smoke_preferences_part,
};

pub const READ_FLAG: &str = "--read-legacy-window-preferences";

fn load(path: &Path) -> Result<Option<String>, String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Could not open the native preferences file.".into()),
    };
    let mut contents = String::new();
    file.take(16_385)
        .read_to_string(&mut contents)
        .map_err(|_| "Could not read native preferences.")?;
    if contents.len() > 16_384 {
        return Err("The native preferences file is too large.".into());
    }
    Ok(Some(contents))
}

impl DesktopCore {
    pub fn load_window_preferences(&self) -> Result<Option<String>, String> {
        load(
            &crate::fsutil::app_data_root()
                .map_err(|e| e.to_string())?
                .join("window-preferences.json"),
        )
    }

    pub fn save_window_preferences(&self, json: &str) -> Result<(), String> {
        let path = crate::fsutil::app_data_root()
            .map_err(|e| e.to_string())?
            .join("window-preferences.json");
        crate::fsutil::atomic_write(&path, json.as_bytes(), 0o600)
            .map_err(|_| "Could not save native preferences.".into())
    }
}

/// Read only the supported settings from the matching profile in a disposable process.
pub fn import_legacy() -> Result<serde_json::Value, String> {
    let exe = std::env::current_exe().map_err(|_| "Could not locate the preferences reader.")?;
    for origin in ["installed", "development"] {
        if origin == "development"
            && crate::app_profile::CURRENT != crate::app_profile::AppProfile::Development
        {
            break;
        }
        let result = crate::process::background_command(&exe)
            .args([READ_FLAG, origin])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| "Could not start the preferences reader.")?;
        if !result.status.success() || result.stdout.len() > 4 * 1024 {
            return Err(
                "Could not import earlier settings. Lunport will retry on its next launch.".into(),
            );
        }
        let value: serde_json::Value = serde_json::from_slice(&result.stdout)
            .map_err(|_| "Could not read earlier settings.")?;
        if !value.is_null() {
            return Ok(value);
        }
    }
    Ok(serde_json::json!({}))
}
