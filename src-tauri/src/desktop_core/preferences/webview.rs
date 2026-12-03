use rand_core::{OsRng, RngCore};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{webview::PageLoadEvent, Manager, Url, WebviewUrl, WebviewWindowBuilder};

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
    let result = run_part("write").and_then(|()| run_part("read"));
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
    #[cfg(target_os = "macos")]
    id: [u8; 16],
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
    #[cfg(target_os = "macos")]
    let id = {
        // Older WebKit versions silently fall back to the default store. Never seed that store.
        let os = std::process::Command::new("/usr/bin/sw_vers")
            .arg("-productVersion")
            .output()
            .map_err(|e| e.to_string())?;
        if !os.status.success()
            || !String::from_utf8_lossy(&os.stdout)
                .split('.')
                .next()
                .and_then(|n| n.parse::<u32>().ok())
                .is_some_and(|v| v >= 14)
        {
            return Err(
                "The isolated persistent WebView fixture requires macOS 14 or newer.".into(),
            );
        }
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(directory.as_os_str().as_encoded_bytes());
        <[u8; 16]>::try_from(&hash[..16]).unwrap()
    };
    if part == "clean" {
        #[cfg(target_os = "macos")]
        {
            let mut context = crate::embedded_context();
            context.config_mut().app.windows.clear();
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_secs(15));
                std::process::exit(1);
            });
            let app = tauri::Builder::default()
                .register_uri_scheme_protocol("tauri", |_, _| {
                    tauri::http::Response::builder()
                        .header("Content-Type", "text/html")
                        .body(b"<!doctype html>".to_vec())
                        .unwrap()
                })
                .setup(move |app| {
                    app.set_activation_policy(tauri::ActivationPolicy::Prohibited);
                    // Initialize WebKit's main run loop before removing an inactive store.
                    // This window has a separate, nonpersistent store.
                    WebviewWindowBuilder::new(
                        app,
                        "fixture-cleanup",
                        WebviewUrl::CustomProtocol("tauri://localhost/".parse()?),
                    )
                    .visible(false)
                    .focused(false)
                    .incognito(true)
                    .build()?;
                    let handle = app.handle().clone();
                    tauri::async_runtime::spawn(async move {
                        let removed = handle.remove_data_store(id).await;
                        if let Err(error) = &removed {
                            eprintln!("Could not clean up the isolated store: {error}");
                        }
                        handle.exit(if removed.is_ok() { 0 } else { 1 });
                    });
                    Ok(())
                })
                .build(context)
                .map_err(|e| e.to_string())?;
            if app.run_return(|_, _| {}) != 0 {
                return Err("Could not remove the fixture store.".into());
            }
        }
        return Ok(());
    }
    if !matches!(part, "write" | "read") {
        return Err("Unknown preferences fixture step.".into());
    }
    let value = run(
        "installed",
        Some(Fixture {
            directory: &directory,
            write: part == "write",
            #[cfg(target_os = "macos")]
            id,
        }),
    )?;
    if value
        != serde_json::json!({"theme":"light","terminalFontSize":19,"autoCheckUpdates":false,"updateChannel":"beta","fontSize":16,"confirmTerminalClose":false,"terminalId":null})
    {
        return Err("The saved WebView settings did not match the fixture.".into());
    }
    println!("Verified isolated {part}.");
    Ok(())
}

fn run(origin: &str, fixture: Option<Fixture<'_>>) -> Result<serde_json::Value, String> {
    let mut context = crate::embedded_context();
    if fixture.is_none() {
        crate::app_profile::CURRENT.verify_tauri_config(context.config())?;
        #[cfg(target_os = "macos")]
        {
            // WKWebsiteDataStore.default() is scoped by the OS bundle identity.
            use core_foundation::{
                base::TCFType,
                bundle::{CFBundle, CFBundleGetIdentifier},
                string::CFString,
            };
            let bundle = CFBundle::main_bundle();
            let id = unsafe { CFBundleGetIdentifier(bundle.as_concrete_TypeRef()) };
            if id.is_null()
                || unsafe { CFString::wrap_under_get_rule(id) }.to_string()
                    != crate::identity::current().app_id
            {
                return Err(
                    "The WebView reader is running under a different bundle identity.".into(),
                );
            }
        }
    }
    context.config_mut().app.windows.clear();
    let marker = format!("{:016x}{:016x}", OsRng.next_u64(), OsRng.next_u64());
    let document = page(&marker);
    let mut url = match origin {
        "installed" => Url::parse(if cfg!(windows) {
            "http://tauri.localhost"
        } else {
            "tauri://localhost"
        })
        .unwrap(),
        "development"
            if crate::app_profile::CURRENT == crate::app_profile::AppProfile::Development =>
        {
            context
                .config()
                .build
                .dev_url
                .clone()
                .ok_or("Missing development origin.")?
        }
        _ => return Err("Unknown WebView preferences origin.".into()),
    };
    url.set_path(&format!("/native-preferences-{marker}"));
    if origin == "development" {
        serve_development_page(&url, &document)?;
    }
    // A crashed WebView or a machine without a display must not hang the importing owner.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(15));
        std::process::exit(1);
    });
    let result = Arc::new(Mutex::new(None));
    let report = result.clone();
    let directory = fixture
        .as_ref()
        .map(|fixture| fixture.directory.to_path_buf());
    #[cfg(target_os = "macos")]
    let store_id = fixture.as_ref().map(|fixture| fixture.id);
    let legacy = crate::legacy_identity::current().main_binary;
    let args = [
        marker.as_str(),
        &format!("{legacy}-settings"),
        &format!("{legacy}-theme"),
    ]
    .map(|s| serde_json::to_string(s).unwrap())
    .join(",");
    let reader = include_str!("read.js");
    let script = if fixture.as_ref().is_some_and(|f| f.write) {
        format!("({})(({reader}),{args})", include_str!("fixture.js"))
    } else {
        format!("({reader})({args})")
    };
    let app = tauri::Builder::default()
        .register_uri_scheme_protocol("tauri", move |_, _| {
            tauri::http::Response::builder()
                .header("Content-Type", "text/html; charset=utf-8")
                .header("Cache-Control", "no-store")
                .body(document.clone().into_bytes())
                .unwrap()
        })
        .setup(move |app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Prohibited);
            let expected = url.clone();
            let url_for_page = url.clone();
            let mut builder = WebviewWindowBuilder::new(
                app,
                "preferences-reader",
                WebviewUrl::CustomProtocol(url),
            )
            .visible(false)
            .focused(false)
            .focusable(false)
            .skip_taskbar(true)
            .on_navigation(move |dest| *dest == expected)
            .on_page_load(move |view, payload| {
                if !matches!(payload.event(), PageLoadEvent::Finished)
                    || payload.url() != &url_for_page
                {
                    return;
                }
                let app = view.app_handle().clone();
                let report = report.clone();
                let collected = view.eval_with_callback(script.clone(), move |raw| {
                    let envelope: Option<serde_json::Value> = serde_json::from_str(&raw).ok();
                    if let Some(value) = envelope.as_ref().and_then(|e| e.get("settings")) {
                        *report.lock().unwrap() = Some(value.clone());
                    }
                    app.exit(0);
                });
                if collected.is_err() {
                    view.app_handle().exit(1);
                }
            });
            if let Some(directory) = directory {
                builder = builder.data_directory(directory);
                #[cfg(target_os = "macos")]
                {
                    builder = builder.data_store_identifier(store_id.unwrap());
                }
            }
            builder.build()?;
            Ok(())
        })
        .build(context)
        .map_err(|_| "Could not open the preferences WebView.")?;
    app.run_return(|_, _| {});
    let value = result.lock().unwrap().take();
    value.ok_or_else(|| "Could not read the earlier WebView settings.".into())
}
