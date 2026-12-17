#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use crate::i18n::tr;
#[cfg(feature = "owned-core")]
mod ai_request;
#[cfg(feature = "owned-core")]
mod approval;
mod backend;
#[cfg(feature = "owned-core")]
mod connect_request;
#[cfg(feature = "owned-core")]
mod connections;
mod databases;
#[cfg(feature = "owned-core")]
mod human_cli;
#[cfg(feature = "owned-core")]
mod identity;
#[cfg(all(feature = "owned-core", target_os = "macos"))]
mod installation;
mod i18n;
mod layout;
mod link;
mod network;
#[cfg(feature = "owned-core")]
mod migration;
#[cfg(feature = "owned-core")]
mod owned_session;
#[path = "../paint.rs"]
mod paint;
mod quit;
mod settings;
#[cfg(feature = "owned-core")]
mod system;
mod terminal;
mod tmux_control;
mod tmux_view;
mod ui;
#[cfg(feature = "owned-core")]
mod updates;
mod workspace;

use gpui::{
    AnyWindowHandle, App, Application, Bounds, DisplayId, TitlebarOptions, WindowBounds,
    WindowOptions, prelude::*, px, size,
};
use std::{env, path::PathBuf, process::ExitCode};
use workspace::{Source, Workspace};

fn run() -> Result<(), String> {
    #[cfg(feature = "owned-core")]
    if let Some(result) = lunport_service::desktop_core::workspace_change::dispatch() {
        return result;
    }
    #[cfg(feature = "owned-core")]
    if let Some(result) = lunport_service::desktop_core::updates::dispatch() {
        return result;
    }
    let args: Vec<_> = env::args_os().skip(1).collect();
    #[cfg(feature = "owned-core")]
    if let [flag, origin] = args.as_slice()
        && flag == lunport_service::desktop_core::preferences::READ_FLAG
    {
        return lunport_service::desktop_core::preferences::read_legacy_window_preferences(
            origin.to_str().unwrap_or(""),
        );
    }
    #[cfg(feature = "owned-core")]
    if matches!(args.as_slice(), [flag] if flag == "--smoke-settings-import") {
        return lunport_service::desktop_core::preferences::smoke_legacy_window_preferences();
    }
    #[cfg(feature = "owned-core")]
    if let [flag, part, directory] = args.as_slice()
        && flag == "--smoke-settings-part"
    {
        return lunport_service::desktop_core::preferences::smoke_preferences_part(
            part.to_str().unwrap_or(""),
            directory.as_ref(),
        );
    }
    #[cfg(feature = "owned-core")]
    let runtime;
    #[cfg(feature = "owned-core")]
    let host = matches!(args.as_slice(), [flag] if flag == "--host");
    #[cfg(feature = "owned-core")]
    let hidden = host
        && lunport_service::starts_hidden(
            env::var_os(lunport_service::START_HIDDEN_ENV).as_deref(),
        );
    #[cfg(feature = "owned-core")]
    let mut listener = None;
    #[cfg(all(debug_assertions, feature = "owned-core"))]
    let system_smoke = matches!(args.as_slice(),[flag] if flag=="--smoke-system" || (cfg!(any(target_os="linux", windows)) && flag=="--smoke-system-hotkey") || (cfg!(target_os="linux") && flag=="--smoke-system-unbound"));
    #[cfg(all(debug_assertions, feature = "owned-core", target_os = "macos"))]
    let installation_smoke =
        matches!(args.as_slice(), [flag] if flag == "--smoke-installation");
    let source = match args.as_slice() {
        #[cfg(all(debug_assertions, feature = "owned-core"))]
        _ if system_smoke => Source::Smoke,
        // The interface on a synthetic library that exists in memory only, for looking at it without a profile.
        #[cfg(all(debug_assertions, feature = "owned-core"))]
        [flag, ..] if flag == "--preview" && args.len() <= 2 => {
            let (core, directory) = lunport_service::desktop_core::isolated_preview()?;
            core.keep_ai_access_unsaved();
            // The library's folder lasts as long as the process.
            std::mem::forget(directory);
            runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())?;
            Source::Owned {
                core,
                runtime: runtime.handle().clone(),
            }
        }
        // The MCP adapter an AI client starts: JSON-RPC on standard input and output, every tool served by the running owner.
        #[cfg(feature = "owned-core")]
        [flag] if flag == "--mcp" => {
            use lunport_service::identity_migration::{self, Entry};
            identity_migration::run_before_startup(Entry::Mcp, false);
            lunport_service::mcp::run_stdio();
            return Ok(());
        }
        #[cfg(all(debug_assertions, feature = "owned-core", target_os = "macos"))]
        _ if installation_smoke => Source::Smoke,
        #[cfg(feature = "owned-core")]
        [command, arguments @ ..] if command == "connect" => {
            use lunport_service::identity_migration::{self, Entry};
            identity_migration::run_before_startup(Entry::Connect, false);
            std::process::exit(lunport_service::cli::run_connect(arguments));
        }
        #[cfg(feature = "owned-core")]
        args if host || args.is_empty() || matches!(args, [flag] if flag == "--owned") => {
            if identity::preflight(hidden)? {
                return Ok(());
            }
            let launch = match lunport_service::desktop_core::DesktopCore::open_for_startup(hidden)
            {
                Ok(launch) => launch,
                Err(reason) if lunport_service::desktop_core::human_cli::another_owner(&reason) => {
                    if hidden {
                        return Ok(());
                    }
                    return lunport_service::desktop_core::human_cli::activate_existing()
                        .map_err(|error| format!("{reason} {error}"));
                }
                Err(reason) => return Err(reason),
            };
            runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())?;
            match launch {
                lunport_service::desktop_core::startup::Launch::Ready(core) => {
                    listener = Some(human_cli::Listener::start(&core)?);
                    Source::Owned {
                        core,
                        runtime: runtime.handle().clone(),
                    }
                }
                lunport_service::desktop_core::startup::Launch::Migration(gate) => {
                    return migration::run(gate, runtime, host);
                }
            }
        }
        [flag] if flag == "--smoke" => Source::Smoke,
        [flag, path] if flag == "--backend" => {
            let path = PathBuf::from(path);
            if !path.is_absolute() || !path.is_file() {
                return Err("Choose the full path to a built Lunport backend executable.".into());
            }
            Source::Backend(path)
        }
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{}", usage());
            return Ok(());
        }
        _ => return Err(usage().into()),
    };
    #[cfg(all(target_os = "linux", feature = "owned-core"))]
    system::register_portal_identity();
    let application = Application::new();
    let application = application.with_assets(ui::Assets);
    #[cfg(feature = "owned-core")]
    if matches!(source, Source::Owned { .. }) {
        application.on_reopen(|cx| connections::open(None, cx));
    }
    application.run(move |cx: &mut App| {
        #[cfg(all(feature = "owned-core", target_os = "macos"))]
        show_dock_icon();
        gpui_component::init(cx);
        // Single-line fields emit PressEnter and propagate. Consume the action after
        // their parents handle it, before a platform commits a newline as text.
        cx.on_action(|_: &gpui_component::input::Enter, _| {});
        settings::init(&source, cx);
        terminal::bind_keys(cx);
        workspace::bind_keys(cx);
        #[cfg(feature = "owned-core")]
        lunport_terminal_replay::quit_after_last_window_if(cx, human_cli::should_quit);
        #[cfg(not(feature = "owned-core"))]
        lunport_terminal_replay::quit_after_last_window(cx);
        #[cfg(feature = "owned-core")]
        connections::init(source.clone(), cx);
        #[cfg(all(debug_assertions, feature = "owned-core"))]
        if system_smoke {
            system::smoke(&args[0], cx);
            return;
        }
        #[cfg(all(debug_assertions, feature = "owned-core", target_os = "macos"))]
        if installation_smoke {
            installation::smoke(cx);
            return;
        }
        #[cfg(feature = "owned-core")]
        if let Source::Owned { core, .. } = &source {
            #[cfg(target_os = "macos")]
            let installed_owner = listener.is_some();
            if let Some(listener) = listener {
                listener.attach(host, cx);
                identity::mcp_notice::load(cx);
            }
            system::init(core.clone(), cx);
            if !hidden {
                connections::open(None, cx);
                // A preview is looked at beside other work, so it leaves the keyboard where it was.
                #[cfg(debug_assertions)]
                let preview = args.first().is_some_and(|flag| flag == "--preview");
                #[cfg(not(debug_assertions))]
                let preview = false;
                if !preview {
                    cx.activate(true);
                }
            }
            // The preview can start on one of the Workspace's documents.
            #[cfg(debug_assertions)]
            if let [flag, document] = args.as_slice()
                && flag == "--preview"
            {
                connections::preview(document.to_str().unwrap_or_default(), cx);
            }
            #[cfg(target_os = "macos")]
            if installed_owner {
                installation::init(core.clone(), hidden, cx);
            }
            return;
        }
        let smoke = matches!(source, Source::Smoke);
        open_workspace(source, None, smoke, cx).expect("open the workspace window");
        cx.activate(true);
    });
    Ok(())
}

/// The Dock shows a bundle's own icon. A program started outside a bundle has none, and takes the product's here.
#[cfg(all(feature = "owned-core", target_os = "macos"))]
fn show_dock_icon() {
    use objc2::{class, msg_send, runtime::AnyObject};
    const ICON: &[u8] = include_bytes!("../../../src-tauri/icons/128x128@2x.png");
    let bundled = std::env::current_exe()
        .is_ok_and(|path| path.to_string_lossy().contains(".app/Contents/MacOS/"));
    if bundled {
        return;
    }
    // SAFETY: the application object exists once GPUI runs this on the main thread, and the image keeps its own copy of the bytes.
    unsafe {
        let data: *mut AnyObject = msg_send![
            class!(NSData),
            dataWithBytes: ICON.as_ptr().cast::<std::ffi::c_void>(),
            length: ICON.len()
        ];
        let image: *mut AnyObject = msg_send![class!(NSImage), alloc];
        let image: *mut AnyObject = msg_send![image, initWithData: data];
        if image.is_null() {
            return;
        }
        let application: *mut AnyObject = msg_send![class!(NSApplication), sharedApplication];
        let _: () = msg_send![application, setApplicationIconImage: image];
    }
}

fn window_options() -> gpui::WindowOptions {
    gpui::WindowOptions {
        #[cfg(all(target_os = "linux", feature = "owned-core"))]
        app_id: Some(lunport_service::identity::current().app_id.into()),
        ..Default::default()
    }
}

fn open_workspace(
    source: Source,
    display: Option<DisplayId>,
    smoke: bool,
    cx: &mut App,
) -> Result<AnyWindowHandle, String> {
    let bounds = Bounds::centered(display, size(px(1100.), px(720.)), cx);
    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            display_id: display,
            window_min_size: Some(size(px(720.), px(450.))),
            // The header takes the title bar's place on macOS, under the window's own buttons.
            titlebar: Some(TitlebarOptions {
                title: Some(tr("Workspace").into()),
                appears_transparent: cfg!(target_os = "macos"),
                traffic_light_position: cfg!(target_os = "macos")
                    .then(|| gpui::point(px(14.), px(17.))),
            }),
            ..crate::window_options()
        },
        move |window, cx| {
            window.set_window_title(tr("Workspace"));
            settings::watch_window(window);
            let workspace = cx.new(|cx| Workspace::new(source, window, cx));
            let weak = workspace.downgrade();
            window.on_window_should_close(cx, move |window, cx| {
                weak.update(cx, |view, cx| view.request_window_close(window, cx))
                    .unwrap_or(true)
            });
            if smoke {
                workspace.update(cx, |view, cx| view.smoke(window, cx));
            }
            #[cfg(feature = "owned-core")]
            connections::register_workspace(window, &workspace, cx);
            cx.new(|cx| gpui_component::Root::new(workspace, window, cx))
        },
    )
    .map(Into::into)
    .map_err(|e| e.to_string())
}

fn usage() -> &'static str {
    if cfg!(feature = "owned-core") {
        "Usage: lunport-desktop [--owned | --host | --mcp | --backend <absolute-path> | --smoke]\n       lunport-desktop connect <alias> | --id <host-id>"
    } else {
        "Usage: lunport-desktop --backend <absolute-path> | --smoke"
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
