use rand_core::{OsRng, RngCore};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;
use url::Url;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod linux;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod macos;
#[cfg(windows)]
#[path = "windows.rs"]
mod windows;

#[cfg(target_os = "linux")]
use self::linux as platform;
#[cfg(target_os = "macos")]
use self::macos as platform;
#[cfg(windows)]
use self::windows as platform;

const MAX_RESULT: usize = 4 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);
const WINDOWS_FIXTURE_TIMEOUT: Duration = Duration::from_secs(60);

fn page(marker: &str) -> String {
    format!(
        r#"<!doctype html><html data-reader="{marker}"><head><meta http-equiv="Content-Security-Policy" content="default-src 'none'"></head><body></body></html>"#
    )
}

/// Claim every loopback address the configured development origin resolves to. If Vite or
/// another service owns a port, leave the import pending rather than loading its content.
fn serve_development_page(url: &Url, document: &str) -> Result<(), String> {
    let host = url.host_str().ok_or("Missing development host.")?;
    if url.scheme() != "http" || host != "localhost" {
        return Err("Unsupported development origin.".into());
    }
    let mut listeners = Vec::new();
    for address in (
        host,
        url.port_or_known_default()
            .ok_or("Missing development port.")?,
    )
        .to_socket_addrs()
        .map_err(|_| "Could not resolve localhost.")?
    {
        if !address.ip().is_loopback() {
            return Err("Invalid development origin.".into());
        }
        if listeners
            .iter()
            .any(|s: &TcpListener| s.local_addr().ok() == Some(address))
        {
            continue;
        }
        listeners
            .push(TcpListener::bind(address).map_err(|_| "The development origin is in use.")?);
    }
    if listeners.is_empty() {
        return Err("Missing loopback address.".into());
    }
    let expected = format!("GET {} HTTP/", url.path());
    for listener in listeners {
        let expected = expected.clone();
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{document}", document.len());
        std::thread::spawn(move || {
            for accepted in listener.incoming() {
                let Ok(mut stream) = accepted else { break };
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                let mut request = BufReader::new((&stream).take(16 * 1024));
                let mut line = Vec::new();
                let matches_path = request.read_until(b'\n', &mut line).is_ok()
                    && line.starts_with(expected.as_bytes());
                let complete = loop {
                    line.clear();
                    match request.read_until(b'\n', &mut line) {
                        Ok(0) | Err(_) => break false,
                        Ok(_) if line == b"\r\n" => break true,
                        Ok(_) => {}
                    }
                };
                let reply = if matches_path && complete {
                    response.as_bytes()
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(reply);
            }
        });
    }
    Ok(())
}

pub fn read_legacy_window_preferences(origin: &str) -> Result<(), String> {
    let value = run(origin, None)?;
    println!("{value}");
    Ok(())
}

pub fn smoke_legacy_window_preferences() -> Result<(), String> {
    if crate::app_profile::CURRENT.allows_os_integrations() {
        return Err("The isolated WebView fixture requires the Development profile.".into());
    }
    let temp = tempfile::Builder::new()
        .prefix("lunport-preferences-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let run_part = |part| {
        let output =
            crate::process::background_command(std::env::current_exe().map_err(|e| e.to_string())?)
                .args(["--smoke-settings-part", part])
                .arg(temp.path())
                .output()
                .map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "Isolated WebView {part} failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        if part != "clean" && output.stdout != format!("Verified isolated {part}.\n").as_bytes() {
            return Err(format!("The isolated {part} did not verify its settings."));
        }
        Ok(())
    };
    let result = run_part("empty")
        .and_then(|()| run_part("write"))
        .and_then(|()| run_part("read"));
    #[cfg(target_os = "macos")]
    let cleanup = run_part("clean");
    result?;
    #[cfg(target_os = "macos")]
    cleanup?;
    println!("Restored settings written by a previous process in an isolated, persistent WebView.");
    Ok(())
}

struct Fixture<'a> {
    directory: &'a Path,
    write: bool,
}

pub fn smoke_preferences_part(part: &str, directory: &Path) -> Result<(), String> {
    if crate::app_profile::CURRENT.allows_os_integrations() {
        return Err("The isolated WebView fixture requires the Development profile.".into());
    }
    let directory = directory.canonicalize().map_err(|e| e.to_string())?;
    let temporary = std::env::temp_dir()
        .canonicalize()
        .map_err(|e| e.to_string())?;
    if directory.parent() != Some(temporary.as_path())
        || !directory
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("lunport-preferences-"))
    {
        return Err("Expected an isolated preferences fixture directory.".into());
    }
    if part == "clean" {
        #[cfg(target_os = "macos")]
        {
            start_watchdog(true);
            platform::clean_fixture(&directory)?;
        }
        return Ok(());
    }
    if !matches!(part, "empty" | "write" | "read") {
        return Err("Unknown preferences fixture step.".into());
    }
    let value = run(
        "installed",
        Some(Fixture {
            directory: &directory,
            write: part == "write",
        }),
    )?;
    let expected = if part == "empty" {
        serde_json::Value::Null
    } else {
        serde_json::json!({
            "theme": "light",
            "terminalFontSize": 19,
            "autoCheckUpdates": false,
            "updateChannel": "beta",
            "fontSize": 16,
            "confirmTerminalClose": false,
            "terminalId": null
        })
    };
    if value != expected {
        return Err("The saved WebView settings did not match the fixture.".into());
    }
    println!("Verified isolated {part}.");
    Ok(())
}

// A crashed WebView or an unavailable display must not hang the importing owner.
// Only the disposable reader process calls this watchdog.
fn start_watchdog(isolated_fixture: bool) {
    let windows_fixture = cfg!(windows) && isolated_fixture;
    let timeout = if windows_fixture {
        WINDOWS_FIXTURE_TIMEOUT
    } else {
        TIMEOUT
    };
    std::thread::spawn(move || {
        std::thread::sleep(timeout);
        if windows_fixture {
            eprintln!("The isolated WebView2 fixture timed out during startup, settings access, or shutdown.");
        }
        std::process::exit(1);
    });
}

struct Page<'a> {
    url: &'a Url,
    document: Option<&'a str>,
    script: &'a str,
}

fn run(origin: &str, fixture: Option<Fixture<'_>>) -> Result<serde_json::Value, String> {
    let installed = match origin {
        "installed" => true,
        "development"
            if crate::app_profile::CURRENT == crate::app_profile::AppProfile::Development =>
        {
            false
        }
        _ => return Err("Unknown WebView preferences origin.".into()),
    };
    let mut url = Url::parse(if !installed {
        // Older development builds shared this origin with their local Vite server.
        "http://localhost:1420"
    } else if cfg!(windows) {
        "http://tauri.localhost"
    } else {
        "tauri://localhost"
    })
    .expect("valid legacy origin");
    let marker = format!("{:016x}{:016x}", OsRng.next_u64(), OsRng.next_u64());
    let document = page(&marker);
    url.set_path(&format!("/native-preferences-{marker}"));

    let legacy = crate::legacy_identity::current().main_binary;
    let args = [
        marker.as_str(),
        &format!("{legacy}-settings"),
        &format!("{legacy}-theme"),
    ]
    .map(|s| serde_json::to_string(s).unwrap())
    .join(",");
    let reader = include_str!("read.js");
    let reads_settings = if fixture.as_ref().is_some_and(|f| f.write) {
        format!("({})(({reader}),{args})", include_str!("fixture.js"))
    } else {
        format!("({reader})({args})")
    };
    let script = format!("JSON.stringify({reads_settings})");
    start_watchdog(fixture.is_some());
    if !installed {
        serve_development_page(&url, &document)?;
    }
    let Some(raw) = platform::read(
        Page {
            url: &url,
            document: installed.then_some(document.as_str()),
            script: &script,
        },
        fixture,
    )?
    else {
        return Ok(serde_json::Value::Null);
    };

    parse_result(&raw)
}

fn parse_result(raw: &str) -> Result<serde_json::Value, String> {
    let error = "Could not read the earlier WebView settings.";
    if raw.len() > MAX_RESULT {
        return Err(error.into());
    }
    let mut envelope: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(raw).map_err(|_| error)?;
    envelope
        .remove("settings")
        .filter(|settings| settings.is_object() || settings.is_null())
        .ok_or_else(|| error.into())
}

/// A persistent engine with no old storage is equivalent to an empty profile. Preserve
/// access errors so the owner leaves the import pending when the profile cannot be inspected.
#[cfg(any(target_os = "linux", windows))]
fn has_store(root: &Path, paths: &[&str]) -> Result<bool, String> {
    for path in paths {
        if root
            .join(path)
            .try_exists()
            .map_err(|_| "Could not inspect the earlier WebView profile.")?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unreadable_webview_does_not_report_an_empty_profile() {
        assert!(parse_result(r#"{"error":true}"#).is_err());
        assert!(parse_result(r#"{"settings":false}"#).is_err());
        assert_eq!(
            parse_result(r#"{"settings":null}"#).unwrap(),
            serde_json::Value::Null
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn an_existing_native_profile_may_have_no_legacy_webview_store() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("window-preferences.json"), "{}").unwrap();
        assert!(!has_store(root.path(), &["first", "second"]).unwrap());

        std::fs::create_dir(root.path().join("second")).unwrap();
        assert!(has_store(root.path(), &["first", "second"]).unwrap());
    }
}
