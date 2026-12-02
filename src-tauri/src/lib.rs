pub mod write_policy;
pub mod app_profile;
pub mod identity;
pub mod legacy_identity;
#[cfg(target_os = "macos")]
mod about;
pub mod cli;
pub mod native_workspace;
pub mod desktop_core;
mod sync;
pub use sync::central::controller::enabled as central_sync_available;
mod config;
mod connect;
mod connection_probe;
mod desktop_windows;
mod diagnostics;
mod error;
mod fsutil;
mod gcp;
pub mod host_start;
pub mod identity_migration;
mod ipc;
mod known_hosts;
#[cfg(target_os = "macos")]
pub mod macos_health;
#[cfg(target_os = "macos")]
pub mod macos_install;
pub mod mcp;
pub mod mcp_setup;
mod os_auth;
mod process;
mod quick_connect;
mod secrets;
mod session;
mod settings_io;
mod ssh;
mod state;
mod tray;
mod updater_channel;
pub mod vault;
mod window_placement;

use connect::connect_list_terminals;
use known_hosts::{known_hosts_list, known_hosts_remove};
use mcp::{mcp_activity, mcp_set_approval_mode, mcp_set_transfer_limit, mcp_resolve_request, mcp_set_enabled, mcp_set_host_allowed, mcp_set_group_allowed, mcp_set_database_allowed, mcp_status};
use session::hostkey_window::{hostkey_pending, hostkey_resolve};
use settings_io::{settings_export, settings_import};
use tauri::Manager;
use tray::tray_set_visible;
use updater_channel::{updater_check_beta, updater_install_beta};

/// 端到端 smoke command：回傳目前作業系統（"macos" / "linux" / "windows"）。
#[tauri::command]
fn app_platform() -> String {
    std::env::consts::OS.to_string()
}

#[tauri::command]
fn app_is_development() -> bool {
    app_profile::CURRENT == app_profile::AppProfile::Development
}

#[tauri::command]
fn app_home_dir() -> Result<String, error::AppError> {
    Ok(fsutil::home_dir()?.to_string_lossy().into_owned())
}

/// 設定「關閉視窗時收進系統匣（隱藏）而非結束程式」。
#[tauri::command]
fn app_set_close_to_tray(
    state: tauri::State<state::AppState>,
    enabled: bool,
) -> Result<(), error::AppError> {
    state
        .close_to_tray
        .store(enabled, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    run_app(false, false);
}

/// The desktop app (main.rs).
/// - `host`: started with `--host` (or the older `--mcp-host`) by a client that needed it: the
///   stdio MCP adapter or `lunport connect` (`host_start`). Closing the window hides it instead
///   of ending what the clients are using. (When Lunport already runs, such a launch hands over
///   without showing a window: `second_launch_shows_window`.)
/// - `start_hidden`: see `starts_hidden`. A client's start runs in the background: no window
///   until the user opens it or something needs the user (an MCP approval, a host key).
pub fn run_desktop(host: bool, start_hidden: bool) {
    run_app(host, start_hidden);
}

/// Set to `1` by a client on the Lunport it starts (host_start.rs `host_command`).
/// main.rs reads it, then removes it before anything else runs.
pub const START_HIDDEN_ENV: &str = "LUNPORT_START_HIDDEN";

/// Whether the main window starts hidden, from the value of `LUNPORT_START_HIDDEN`; nothing else
/// decides it. A restart (an update's "Install & restart") reuses the arguments, the host flag
/// included, but inherits an environment without the variable, so it comes back with its window.
pub fn starts_hidden(value: Option<&std::ffi::OsStr>) -> bool {
    value == Some(std::ffi::OsStr::new("1"))
}

/// Show, unminimize and focus the main window.
pub(crate) fn show_main_window(app: &tauri::AppHandle) {
    #[cfg(target_os = "macos")]
    {
        macos_health::request(app, macos_health::Surface::Main);
    }
    #[cfg(not(target_os = "macos"))]
    show_main_window_now(app);
}

pub(crate) fn show_main_window_now(app: &tauri::AppHandle) {
    if let Some(window) = main_window(app) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Initialize the Workspace without making it visible. It owns backend preference sync and update checks.
pub(crate) fn main_window(app: &tauri::AppHandle) -> Option<tauri::WebviewWindow> {
    if let Some(window) = app.get_webview_window(desktop_windows::WORKSPACE) {
        return Some(window);
    }
    let config = app.config().app.windows.iter().find(|w| w.label == desktop_windows::WORKSPACE)?;
    let built = tauri::WebviewWindowBuilder::from_config(app, config).and_then(|window| {
        let window = window.visible(false);
        // The blocked startup view must remain private and leave the migrating data root alone.
        if identity_migration::blocks_startup() {
            window.incognito(true).data_directory(identity_migration::blocked_webview_directory()).build()
        } else {
            window.build()
        }
    });
    match built {
        Ok(window) => Some(window),
        Err(error) => {
            diagnostics::tauri_error("main_window_create_failed", &error);
            #[cfg(windows)]
            diagnostics::show_startup_failure();
            eprintln!("[window] cannot create main window: {error}");
            None
        }
    }
}

/// Only native user activation clears the hidden-host credential gate.
fn show_window_by_user(app: &tauri::AppHandle, show: fn(&tauri::AppHandle)) {
    let hidden = app.state::<state::AppState>().background_credentials_only.swap(false, std::sync::atomic::Ordering::SeqCst);
    show(app);
    if hidden {
        session::legacy_postgres_profiles::window_shown();
    }
}

pub(crate) fn show_main_window_by_user(app: &tauri::AppHandle) {
    show_window_by_user(app, show_main_window);
}

pub(crate) fn show_default_window_by_user(app: &tauri::AppHandle) {
    show_window_by_user(app, desktop_windows::show_default_window);
}

/// What a second launch does in the running Lunport. `args` are the second process's
/// arguments, executable path first, so its mode is `args[1]` (as in main.rs). A host launch
/// means a client could not reach this instance: it needs the bridge or the socket, not a
/// window. Any other launch is the user opening Lunport again.
#[cfg(desktop)]
fn second_launch_shows_window(args: &[String]) -> bool {
    !args.get(1).is_some_and(|mode| host_start::is_host_flag(mode))
}

/// The single-instance plugin stopped a second launch before it started anything and handed
/// its arguments to this instance.
#[cfg(desktop)]
fn on_second_launch(app: &tauri::AppHandle, args: Vec<String>, _cwd: String) {
    #[cfg(target_os = "macos")]
    if args.get(1).is_some_and(|mode| mode == "--window-diagnostics") {
        macos_health::request(app, macos_health::Surface::Diagnostics);
        return;
    }
    // The other start ran the migration before it handed over, and may have moved what this one's left: the window hears of it, and
    // this process restarts when that start moved a credential it reads only when it starts, or, blocked, the folders it waited for.
    if identity_migration::refresh_after_another_start(second_launch_shows_window(&args)) {
        app.restart();
    }
    // A blocked start has no broker to start: whoever launched again sees why.
    if second_launch_shows_window(&args) || identity_migration::blocks_startup() {
        show_default_window_by_user(app);
    } else {
        session::app::start(app);
    }
}

/// The Tauri context this build embeds: `tauri.conf.json` with what `TAURI_CONFIG` merges over it (`tauri:dev` and `tauri:build:dev`
/// pass `tauri.dev.conf.json`). Tauri keeps only part of the configuration in it, so the startup check and its tests read the
/// configuration from here, the way the binary sees it. Tests call this instead of expanding `tauri::generate_context!` again: a
/// Development build on macOS embeds its Info.plist under one fixed symbol, so a second expansion in the library does not compile
/// there (`symbol _EMBED_INFO_PLIST is already defined`).
fn embedded_context() -> tauri::Context {
    tauri::generate_context!()
}

fn run_app(host: bool, start_hidden: bool) {
    // The database ports hold two sockets for every connection, more files than a Mac lets an app open at first.
    #[cfg(unix)]
    session::database_ports::raise_open_file_limit();
    // The data of the identity before the rename has not moved to this version's data root (main.rs ran the migration): an earlier
    // Lunport still runs, or both roots hold data. Nothing may start that creates or writes the data root, diagnostics included; the
    // app shows only its window, which says why and how to go on (`identity_migration_status`).
    let blocked = identity_migration::blocks_startup();
    if !blocked {
        diagnostics::install();
    }
    diagnostics::stage(diagnostics::Stage::Context);
    let mut context = embedded_context();
    // macOS must check CoreAudio before WKWebView. Windows must catch WebView2 creation
    // errors explicitly: Tauri's automatic Ready-time creation turns them into a panic.
    // A blocked start makes its window itself, private (`show_main_window_now`).
    if cfg!(any(target_os = "macos", windows)) || blocked {
        for window in &mut context.config_mut().app.windows {
            window.create = false;
        }
    }
    app_profile::CURRENT.verify_tauri_config(context.config()).expect("Lunport profile configuration mismatch");
    let builder = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let builder = builder
        .menu(about::menu)
        .manage(macos_health::HealthState::default())
        .on_web_content_process_terminate(macos_health::web_content_terminated)
        .on_menu_event(|app, event| {
            if event.id().as_ref() == "window-diagnostics" {
                macos_health::request(app, macos_health::Surface::Diagnostics);
            }
        });
    // Only one Lunport runs at a time: a second launch hands over to the running instance and
    // exits during plugin setup, before any window, the MCP bridge (and its runtime file), the
    // sync engine or the SSH agent starts. It must be the first plugin registered.
    // Each build profile has its own identifier and single-instance namespace.
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(on_second_launch));
    let mut builder = builder
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_dialog::init());
    // Desktop-only plugins (the crates are desktop-target dependencies).
    #[cfg(desktop)]
    {
        builder = builder.manage(updater_channel::PendingBetaUpdate::default());
        if app_profile::CURRENT.allows_os_integrations() {
            builder = builder
                .plugin(tauri_plugin_updater::Builder::new().build())
                .plugin(tauri_plugin_autostart::Builder::new()
                    .app_name(app_profile::CURRENT.autostart_name())
                    .build());
        }
        builder = builder
            // Global quick-connect hotkey; registration is driven from the
            // frontend (`useGlobalHotkey`) via the JS plugin API.
            .plugin(tauri_plugin_global_shortcut::Builder::new().build());
    }
    diagnostics::stage(diagnostics::Stage::Window);
    let application = builder
        .manage(state::AppState::default())
        .manage(tray::TrayState::default())
        .manage(quick_connect::QuickConnect::default())
        .manage(desktop_windows::DesktopWindows::default())
        .setup(move |app| {
            if blocked {
                diagnostics::stage(diagnostics::Stage::Window);
                show_main_window(app.handle());
                return Ok(());
            }
            #[cfg(target_os = "macos")]
            macos_install::repair_login();
            diagnostics::stage(diagnostics::Stage::Setup);
            app.state::<state::AppState>().background_credentials_only.store(host && start_hidden,std::sync::atomic::Ordering::SeqCst);
            // Publish the initial native tray before any worker can request an update.
            // A missing/unavailable notification area must not prevent the main UI from opening.
            diagnostics::stage(diagnostics::Stage::Tray);
            if let Err(error) = tray::rebuild_empty(app.handle()) {
                diagnostics::tauri_error("tray_initialization_failed", &error);
                eprintln!("[tray] initial menu unavailable: {error}");
            }
            diagnostics::stage(diagnostics::Stage::Sync);
            sync::engine::initialize(app.handle())?;
            // The PostgreSQL connections an earlier build kept in a file of its own become saved databases, on a thread of their own:
            // the import neither holds up nor fails the start, and what it cannot do now it does after a later sync round or start.
            session::legacy_postgres_profiles::start(app.handle());
            diagnostics::stage(diagnostics::Stage::Mcp);
            mcp::initialize(app.handle(), host)?;
            // The session broker that `lunport connect` talks to: a failure is recorded, it does not stop the app.
            diagnostics::stage(diagnostics::Stage::Broker);
            session::app::start(app.handle());
            quick_connect::initialize(app.handle());
            #[cfg(target_os = "macos")]
            macos_health::install_diagnostics_menu(app.handle())?;
            if !start_hidden {
                #[cfg(target_os = "macos")]
                if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--window-diagnostics")) {
                    macos_health::request(app.handle(), macos_health::Surface::Diagnostics);
                    return Ok(());
                }
                #[cfg(windows)]
                diagnostics::stage(diagnostics::Stage::Window);
                desktop_windows::show_default_window(app.handle());
            }
            diagnostics::stage(diagnostics::Stage::Ready);
            Ok(())
        })
        .on_page_load(|webview, payload| {
            if webview.label() == "main" && matches!(payload.event(), tauri::webview::PageLoadEvent::Started) {
                // A reloaded workspace cannot own the old JavaScript terminal handles, nor its console sessions.
                webview.app_handle().state::<state::AppState>().session.embedded.close_all();
                webview.app_handle().state::<state::AppState>().session.consoles.close_all();
            }
        })
        .on_window_event(|window, event| {
            if window.label() == "main" && matches!(event, tauri::WindowEvent::Destroyed) {
                window.app_handle().state::<state::AppState>().session.embedded.close_all();
                window.app_handle().state::<state::AppState>().session.consoles.close_all();
            }
            // The host key window: closing it refuses every key it was asking about.
            if window.label() == session::auth_window::AUTH_WINDOW {
                if let tauri::WindowEvent::CloseRequested { .. } = event {window.app_handle().state::<state::AppState>().session.auth_questions.deny_all();}
                return;
            }
            if window.label() == session::hostkey_window::HOSTKEY_WINDOW {
                if let tauri::WindowEvent::CloseRequested { .. } = event {
                    window.app_handle().state::<state::AppState>().session.host_keys.deny_all();
                }
                return;
            }
            // 視窗在前景時以一般間隔輪詢、回到前景立刻同步一輪(同步退避期間要等退避結束);不在前景時省 relay 的配額。
            if let tauri::WindowEvent::Focused(focused) = event {
                let any_focused = *focused || window.app_handle().webview_windows().values().any(|candidate| {
                    candidate.label() != window.label() && candidate.is_focused().unwrap_or(false)
                });
                sync::engine::window_focused(window.app_handle(), any_focused);
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == desktop_windows::SETTINGS {
                    api.prevent_close();
                    desktop_windows::close_settings(window);
                    return;
                }
                let state = window.app_handle().state::<state::AppState>();
                // Open sessions keep the app running too: quitting would end them.
                let keep_running = session::app::hides_on_close(
                    state.close_to_tray.load(std::sync::atomic::Ordering::Relaxed),
                    state.mcp.keep_alive.load(std::sync::atomic::Ordering::Relaxed),
                    session::app::has_sessions(window.app_handle()),
                );
                if keep_running || desktop_windows::other_window_visible(window) {
                    // Keep the WebView alive for its sessions and unsaved work.
                    // The other window or the tray can bring it back.
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    desktop_windows::close_hidden_peer(window);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            app_platform,
            desktop_windows::app_open_desktop_window,
            desktop_windows::app_take_desktop_actions,
            desktop_windows::app_settings_updater_action,
            desktop_windows::app_take_settings_updater_actions,
            desktop_windows::app_publish_settings_updater_state,
            desktop_windows::app_read_settings_updater_state,
            diagnostics::app_open_diagnostics,
            app_is_development,
            #[cfg(target_os = "macos")]
            macos_install::app_installation_status,
            #[cfg(target_os = "macos")]
            macos_install::app_finish_rename,
            identity_migration::commands::identity_migration_status,
            identity_migration::commands::identity_migration_retry,
            identity_migration::commands::identity_migration_retry_credentials,
            identity_migration::commands::identity_migration_resolve_conflict,
            identity_migration::commands::identity_migration_continue_without_moving,
            identity_migration::commands::identity_migration_adopt_credentials,
            identity_migration::commands::identity_migration_put_off_credentials,
            identity_migration::commands::identity_migration_mcp_settings,
            identity_migration::commands::identity_migration_dismiss_mcp_settings,
            quick_connect::app_set_global_hotkey,
            quick_connect::app_take_quick_connect,
            app_home_dir,
            app_set_close_to_tray,
            updater_check_beta,
            updater_install_beta,
            sync::central::commands::central_devices,
            sync::central::commands::central_account_access,
            sync::central::commands::central_revoke_account_device,
            sync::central::commands::central_revoke_device,
            sync::central::commands::central_status,
            sync::central::conflicts::central_conflicts,
            sync::central::conflicts::central_conflict_resolve,
            sync::central::commands::central_server_capabilities,
            sync::central::commands::central_automatic_status,
            sync::central::commands::central_automatic_start,
            sync::central::commands::central_automatic_step,
            sync::central::commands::central_unlock_password,
            sync::central::commands::central_change_server,
            sync::central::commands::central_migration_status,
            sync::central::commands::central_migration_prepare,
            sync::central::commands::central_migration_confirm,
            sync::central::commands::central_migration_continue,
            sync::central::commands::central_sign_in,
            sync::central::commands::central_cancel_sign_in,
            sync::central::commands::central_refresh,
            sync::central::commands::central_sign_out,
            sync::record_commands::records_status,
            sync::record_commands::records_group_create,
            sync::record_commands::records_group_order,
            sync::record_commands::records_group_update,
            sync::record_commands::records_group_delete,
            sync::record_commands::records_host_create,
            sync::record_commands::records_host_update,
            sync::record_commands::records_host_delete,
            sync::record_commands::records_host_move,
            sync::record_commands::records_host_group,
            sync::record_commands::records_sync_now,
            sync::record_commands::records_connect,
            connection_probe::records_host_probe,
            sync::record_commands::records_import_preview,
            sync::record_export::records_hosts_export,
            sync::record_export::workspaces::records_saved_workspaces,
            sync::record_commands::records_import_confirm,
            sync::record_commands::records_import_cancel,
            sync::record_commands::records_import_resume,
            sync::record_commands::records_import_pending,
            sync::record_commands::records_host_verify_key,
            sync::record_commands::records_host_forget_key,
            sync::record_commands::records_key_import,
            sync::record_commands::records_key_import_file,
            sync::record_commands::records_key_generate,
            sync::record_commands::records_key_rename,
            sync::record_commands::records_key_delete,
            session::deploy::records_deploy_preview,
            session::deploy::records_deploy_confirm,
            session::deploy::records_deploy_cancel,
            session::files::records_files_list,
            session::files::records_files_transfer,
            session::files::records_files_cancel,
            sync::record_commands::records_migration_preview,
            sync::record_commands::records_migration_confirm,
            sync::record_commands::records_migration_cancel,
            sync::record_commands::records_migration_resume,
            sync::record_commands::records_migration_pending,
            connect_list_terminals,
            session::embedded::terminal_open,
            session::embedded::terminal_tmux_select,
            session::tunnels::tunnels_list,
            session::tunnels::tunnels_save,
            session::tunnels::tunnels_delete,
            session::tunnels::tunnels_start,
            session::tunnels::tunnels_stop,
            session::databases::databases_list,
            session::databases::databases_save,
            session::databases::databases_delete,
            session::databases::databases_start,
            session::databases::databases_stop,
            session::databases::databases_port_password,
            session::databases::databases_rotate_port_password,
            session::databases::databases_unlock_writes,
            session::databases::databases_lock_writes,
            session::databases::databases_reconnect_locked,
            session::databases::databases_pam_status,
            session::databases::databases_request_grant,
            session::databases::databases_request_route_grant,
            session::databases::databases_list_instances,
            session::databases::databases_parse_url,
            session::database_test::databases_test,
            session::database_test::databases_cancel_test,
            session::database_secrets::databases_login_state,
            session::database_secrets::databases_set_login,
            session::database_secrets::databases_forget_login,
            session::legacy_postgres_profiles::databases_earlier_connections,
            session::database_console::database_console_open,
            session::database_console::database_console_close,
            session::database_console::database_console_run,
            session::database_console::database_console_discard_document,
            session::database_console::database_console_page,
            session::database_console::database_console_cancel,
            session::database_console::database_console_schema,
            session::database_console::database_console_export,
            os_auth::os_unlock_method,
            session::transports::transports_oslogin_profile,
            session::transports::transports_pam_status,
            session::transports::transports_pam_request,
            session::transports::gcp_accounts,
            session::gcloud::gcp_cli_status,
            session::gcloud::gcp_cli_locate_again,
            session::gcloud::gcp_account_action,
            session::gcloud::gcp_account_cancel,
            session::pam::gcp_pam_overview,
            session::pam::gcp_pam_request,
            session::pam::gcp_pam_scope_save,
            session::pam::gcp_pam_scope_remove,
            session::pam::gcp_pam_suggestions,
            session::transports::transports_iap_probe,
            session::embedded::terminal_write,
            session::embedded::terminal_resize,
            session::embedded::terminal_ack,
            session::embedded::terminal_close,
            sync::central::passwords::records_password_status,
            sync::central::passwords::records_password_change,
            known_hosts_list,
            known_hosts_remove,
            tray_set_visible,
            settings_export,
            settings_import,
            mcp_status,
            mcp_activity,
            mcp_setup::mcp_setup_overview,
            mcp_setup::mcp_setup_add,
            mcp_setup::mcp_setup_export,
            mcp_set_approval_mode,
            mcp_set_transfer_limit,
            session::auth_window::auth_pending,
            session::auth_window::auth_resolve,
            mcp_set_enabled,
            mcp_set_host_allowed,
            mcp_set_group_allowed,
            mcp_set_database_allowed,
            mcp_resolve_request,
            hostkey_pending,
            hostkey_resolve,
        ])
        .build(context);
    let application = match application {
        Ok(app) => app,
        Err(error) => {
            diagnostics::tauri_error("gui_build_failed", &error);
            #[cfg(windows)]
            if !start_hidden { diagnostics::show_startup_failure(); }
            eprintln!("[startup] could not build application: {error}");
            return;
        }
    };
    application.run(|app, event| match event {
            // Let macOS activate an already visible window. When all windows are hidden, return to Connections.
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { has_visible_windows, .. } if !has_visible_windows => show_default_window_by_user(app),
            tauri::RunEvent::Exit => {
                diagnostics::stage(diagnostics::Stage::Exit);
                // Quitting ends every session; each terminal is told why.
                session::app::quit(app);
            }
            _ => {}
        });
}

#[cfg(all(test, desktop))]
mod tests {
    use super::*;

    const EXE: &str = "/Applications/Lunport.app/Contents/MacOS/lunport";

    /// The decision for a second launch with these arguments.
    fn shows(list: &[&str]) -> bool {
        let args: Vec<String> = list.iter().map(|s| s.to_string()).collect();
        second_launch_shows_window(&args)
    }

    #[test]
    fn a_second_host_launch_shows_no_window_with_the_new_flag_or_the_old_one() {
        assert!(!shows(&[EXE, "--host"]));
        assert!(!shows(&[EXE, "--mcp-host"]));
        assert!(!shows(&[r"C:\Lunport\lunport.exe", "--host"]));
    }

    #[test]
    fn any_other_second_launch_shows_the_window() {
        assert!(shows(&[EXE]));
        assert!(shows(&[]));
        // Same rule as main.rs: only the first argument picks the mode.
        assert!(shows(&[EXE, "--other", "--host"]));
        assert!(shows(&[EXE, "--mcp"]));
        assert!(shows(&[EXE, "connect", "web"]));
        assert!(shows(&[EXE, "--host=1"]));
    }

    /// Only programs of one version pass this variable to each other (a client starts the app, main.rs reads it), so it takes the
    /// app's variable prefix without a fallback to an older name.
    #[test]
    fn the_hidden_start_variable_has_the_app_prefix() {
        assert_eq!(START_HIDDEN_ENV, "LUNPORT_START_HIDDEN");
    }

    #[test]
    fn only_the_hidden_start_variable_starts_the_window_hidden() {
        use std::ffi::OsStr;
        assert!(starts_hidden(Some(OsStr::new("1"))));
        assert!(!starts_hidden(None));
        assert!(!starts_hidden(Some(OsStr::new(""))));
        assert!(!starts_hidden(Some(OsStr::new("0"))));
        assert!(!starts_hidden(Some(OsStr::new("true"))));
    }

    /// A normal launch, a client's start (the MCP adapter's, `lunport connect`'s) and its restart
    /// after an update: visible, hidden, visible. The environments are what each start sees;
    /// main.rs removes the variable.
    #[test]
    fn a_restart_of_a_client_started_lunport_shows_its_window() {
        use std::collections::HashMap;
        use std::ffi::OsStr;
        let hidden =
            |env: &HashMap<&str, &str>| starts_hidden(env.get(START_HIDDEN_ENV).map(OsStr::new));

        let normal_launch = HashMap::new();
        assert!(!hidden(&normal_launch));

        // host_start.rs `host_command` sets it; main.rs reads it and then removes it from the process.
        let mut client_start = HashMap::from([(START_HIDDEN_ENV, "1")]);
        assert!(hidden(&client_start));
        client_start.remove(START_HIDDEN_ENV);

        // tauri restarts with the same arguments (`--host`) and this process's environment.
        let restart = client_start;
        assert!(!hidden(&restart));
    }
}
