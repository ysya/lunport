//! System-tray and quick-connect events enter the GPUI foreground executor.
use crate::i18n::{message, tr};
#[cfg(debug_assertions)]
mod smoke;
#[cfg(debug_assertions)]
pub(crate) use smoke::run as smoke;
#[cfg(target_os = "linux")]
mod panel;
pub(crate) mod question;
mod tray;
mod visibility;
#[cfg(target_os = "linux")]
mod wayland;
#[cfg(target_os = "linux")]
pub(crate) use wayland::register_portal_identity;

use crate::{connections, settings};
use global_hotkey::{
    GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState,
    hotkey::{Code, HotKey, Modifiers},
};
use gpui::{App, Global, Window};
use lunport_service::desktop_core::{DesktopCore, system::RecordTrayItem};
use std::sync::Arc;

gpui::actions!(native_system, [QuitDesktop]);

enum Event {
    Menu(String),
    QuickConnect,
    #[cfg(target_os = "linux")]
    PortalState(u64, Result<Option<String>, String>),
    #[cfg(target_os = "linux")]
    PortalActivated(u64, Option<String>),
    TrayState(Result<bool, String>),
    #[cfg(target_os = "linux")]
    PanelAvailable(bool),
    #[cfg(target_os = "linux")]
    ReduceMotion(bool),
}

struct System {
    owner: Arc<DesktopCore>,
    tray: Option<tray::Tray>,
    hosts: Vec<RecordTrayItem>,
    tray_visible: Option<bool>,
    tray_active: bool,
    tray_created: bool,
    panel_available: bool,
    hotkey: Option<GlobalHotKeyManager>,
    shortcut: HotKey,
    shortcut_active: bool,
    #[cfg(target_os = "linux")]
    portal: Option<async_channel::Sender<()>>,
    #[cfg(target_os = "linux")]
    activation: Option<wayland::activation::Activation>,
    #[cfg(target_os = "linux")]
    portal_trigger: Option<String>,
    #[cfg(target_os = "linux")]
    generation: u64,
    #[cfg(target_os = "linux")]
    events: async_channel::Sender<Event>,
    hidden: Vec<visibility::Hidden>,
    tray_error: Option<String>,
    shortcut_error: Option<String>,
    login: Option<bool>,
    login_busy: bool,
    login_error: Option<String>,
}
impl Global for System {}

fn install_menus(cx: &mut App) {
    cx.set_menus(vec![gpui::Menu {
        name: lunport_service::identity::current().product_name.into(),
        items: vec![
            gpui::MenuItem::action(tr("Connections"), connections::ShowConnections),
            gpui::MenuItem::action(tr("Workspace"), connections::ShowWorkspace),
            gpui::MenuItem::action(tr("Settings…"), settings::OpenSettings),
            gpui::MenuItem::separator(),
            gpui::MenuItem::action(tr("Quit"), QuitDesktop),
        ],
    }]);
    cx.set_dock_menu(vec![
        gpui::MenuItem::action(tr("Connections"), connections::ShowConnections),
        gpui::MenuItem::action(tr("Workspace"), connections::ShowWorkspace),
    ]);
}

pub(crate) fn refresh_language(cx: &mut App) {
    if !cx.has_global::<System>() {
        return;
    }
    if cfg!(target_os = "macos") {
        install_menus(cx);
    }
    // Republish the tray even when visibility and hosts haven't changed.
    cx.global_mut::<System>().tray_visible = None;
}

pub(crate) fn init(core: Arc<DesktopCore>, cx: &mut App) {
    cx.on_action(|_: &QuitDesktop, cx| connections::request_quit(cx));
    if cfg!(target_os = "macos") {
        cx.bind_keys([gpui::KeyBinding::new("cmd-q", QuitDesktop, None)]);
        install_menus(cx);
    }
    let (send, events) = async_channel::unbounded();
    let menus = send.clone();
    tray_icon::menu::MenuEvent::set_event_handler(Some(move |e: tray_icon::menu::MenuEvent| {
        let _ = menus.try_send(Event::Menu(e.id.0));
    }));
    let shortcut = HotKey::new(
        Some(
            Modifiers::ALT
                | if cfg!(target_os = "macos") {
                    Modifiers::SUPER
                } else {
                    Modifiers::CONTROL
                },
        ),
        Code::KeyK,
    );
    let keys = send.clone();
    GlobalHotKeyEvent::set_event_handler(Some(move |e: GlobalHotKeyEvent| {
        if e.id == shortcut.id() && e.state == HotKeyState::Pressed {
            let _ = keys.try_send(Event::QuickConnect);
        }
    }));
    let tray = tray::Tray::new(send.clone());
    let error = tray.as_ref().err().cloned();
    cx.set_global(System {
        owner: core.clone(),
        tray: tray.ok(),
        hosts: vec![],
        tray_visible: None,
        tray_active: false,
        tray_created: false,
        panel_available: !cfg!(target_os = "linux"),
        hotkey: None,
        shortcut,
        shortcut_active: false,
        #[cfg(target_os = "linux")]
        portal: None,
        #[cfg(target_os = "linux")]
        activation: None,
        #[cfg(target_os = "linux")]
        portal_trigger: None,
        #[cfg(target_os = "linux")]
        generation: 0,
        #[cfg(target_os = "linux")]
        events: send,
        hidden: vec![],
        tray_error: error,
        shortcut_error: None,
        login: None,
        login_busy: false,
        login_error: None,
    });
    cx.spawn(async move |cx| {
        while let Ok(event) = events.recv().await {
            if cx.update(|cx| route_event(event, cx)).is_err() {
                break;
            }
        }
    })
    .detach();
    let mut changes = core.library_changes();
    cx.spawn(async move |cx| {
        loop {
            let owner = core.clone();
            let hosts = cx
                .background_executor()
                .spawn(async move { owner.tray_hosts() })
                .await
                .unwrap_or_default();
            if cx
                .update(|cx| {
                    let system = cx.global_mut::<System>();
                    if system.hosts != hosts {
                        system.hosts = hosts;
                        if system.tray_visible == Some(true) {
                            publish_tray(system, true);
                        }
                    }
                })
                .is_err()
            {
                break;
            }
            if changes.changed().await.is_err() {
                break;
            }
        }
    })
    .detach();
    #[cfg(target_os = "linux")]
    cx.on_app_quit(|cx| {
        cx.global_mut::<System>().activation.take();
        async {}
    })
    .detach();
    cx.defer(apply_preferences);
}

fn route_event(event: Event, cx: &mut App) {
    match event {
        // The shortcut opens Quick connect over the Workspace window, as the web interface's does.
        Event::QuickConnect if cx.global::<System>().hotkey.is_some() => {
            connections::quick_connect(None, cx)
        }
        #[cfg(target_os = "linux")]
        Event::PortalActivated(generation, token) => {
            let system = cx.global::<System>();
            if system.shortcut_active && system.generation == generation {
                connections::open_from_shortcut(token, cx);
            }
        }
        #[cfg(target_os = "linux")]
        Event::PortalState(generation, result) => {
            let system = cx.global_mut::<System>();
            if system.generation != generation {
                return;
            }
            system.portal_trigger = result.as_ref().ok().cloned().flatten();
            system.shortcut_active = system.portal_trigger.is_some();
            system.shortcut_error = result
                .err()
                .map(|e| message("Quick-connect shortcut is unavailable: {0}", &[&e]));
            if !system.shortcut_active && !system.tray_active {
                restore_hidden(cx);
            }
            cx.refresh_windows();
        }
        Event::Menu(id) if id == "connections" => connections::open(None, cx),
        Event::Menu(id) if id == "settings" => settings::open(cx),
        Event::Menu(id) if id == "quit" => connections::request_quit(cx),
        Event::Menu(id) => {
            if let Some(host) = id.strip_prefix("record-connect:") {
                let id = host.to_owned();
                let owner = cx.global::<System>().owner.clone();
                let read = cx
                    .background_executor()
                    .spawn(async move { owner.check_tray_host(&id) });
                cx.spawn(async move |cx| {
                    let answer = read.await;
                    let _ = cx.update(|cx| match answer {
                        Ok(id) => connections::open_tray_host(id, cx),
                        Err(_) => connections::open(None, cx),
                    });
                })
                .detach();
            }
        }
        Event::TrayState(result) => {
            let system = cx.global_mut::<System>();
            system.tray_created = matches!(result, Ok(true));
            system.tray_error = result.err();
            update_tray_state(cx);
        }
        #[cfg(target_os = "linux")]
        Event::ReduceMotion(reduced) => crate::settings::set_toolkit_motion(reduced, cx),
        #[cfg(target_os = "linux")]
        Event::PanelAvailable(available) => {
            cx.global_mut::<System>().panel_available = available;
            update_tray_state(cx);
        }
        Event::QuickConnect => {}
    }
}

fn update_tray_state(cx: &mut App) {
    let system = cx.global_mut::<System>();
    system.tray_active =
        system.tray_created && system.panel_available && system.tray_visible == Some(true);
    if !system.tray_active && !system.hidden.is_empty() && !system.shortcut_active {
        restore_hidden(cx);
    }
    cx.refresh_windows();
}

fn publish_tray(system: &mut System, visible: bool) {
    system.tray_visible = Some(visible);
    if let Some(tray) = &mut system.tray {
        tray.update(tray::Model {
            language: crate::i18n::Language::current(),
            visible,
            hosts: system.hosts.clone(),
        });
    }
}

pub(crate) fn apply_preferences(cx: &mut App) {
    if !cx.has_global::<System>() {
        return;
    }
    let (visible, close, hotkey) = settings::os_preferences(cx);
    let system = cx.global_mut::<System>();
    if system.tray_visible != Some(visible) {
        publish_tray(system, visible);
    }
    #[cfg(target_os = "linux")]
    let portal = cx.compositor_name() == "Wayland";
    #[cfg(not(target_os = "linux"))]
    let portal = false;
    if !portal {
        configure_hotkey(hotkey, cx.global_mut::<System>());
    }
    #[cfg(target_os = "linux")]
    if portal {
        let system = cx.global_mut::<System>();
        if hotkey && system.portal.is_none() {
            let (cancel, stop) = async_channel::bounded(1);
            system.generation = system.generation.wrapping_add(1);
            system.portal = Some(cancel);
            let (generation, events) = (system.generation, system.events.clone());
            cx.background_executor()
                .spawn(wayland::listen(generation, events, stop))
                .detach();
        } else if !hotkey && system.portal.take().is_some() {
            system.generation = system.generation.wrapping_add(1);
            system.portal_trigger = None;
            system.shortcut_active = false;
            system.shortcut_error = None;
        }
    }
    let system = cx.global::<System>();
    if !close || (!visible && !system.shortcut_active) {
        restore_hidden(cx);
    }
}

fn configure_hotkey(hotkey: bool, system: &mut System) {
    if hotkey && system.hotkey.is_none() {
        let registration = GlobalHotKeyManager::new().and_then(|manager| {
            manager.register(system.shortcut)?;
            Ok(manager)
        });
        match registration {
            Ok(manager) => {
                system.hotkey = Some(manager);
                system.shortcut_active = true;
                system.shortcut_error = None;
            }
            Err(error) => {
                system.shortcut_error =
                    Some(message("Quick-connect shortcut is unavailable: {0}", &[&error]))
            }
        }
    } else if !hotkey {
        if let Some(manager) = system.hotkey.take() {
            let _ = manager.unregister(system.shortcut);
        }
        system.shortcut_error = None;
        system.shortcut_active = false;
    }
}

fn restore_hidden(cx: &mut App) {
    let handles = std::mem::take(&mut cx.global_mut::<System>().hidden);
    cx.defer(move |cx| {
        for hidden in handles {
            #[cfg(target_os = "linux")]
            if cx.compositor_name() == "Wayland"
                && connections::restore_wayland_launcher(hidden.handle, cx)
            {
                continue;
            }
            let _ = hidden.handle.update(cx, |_, w, _| {
                hidden.show(w);
                w.activate_window();
            });
        }
    });
}

/// Whether closing `window` would end an owner that must go on serving. GPUI ends the application with its last window on Linux,
/// so an owner that was started for a client, or that a client still uses, keeps that window, hidden.
#[cfg(target_os = "linux")]
fn must_outlive(window: &Window, cx: &App) -> bool {
    let handle = Window::window_handle(window);
    cx.windows().iter().all(|other| *other == handle) && !crate::human_cli::should_quit(cx)
}

#[cfg(not(target_os = "linux"))]
fn must_outlive(_: &Window, _: &App) -> bool {
    false
}

/// Called on native close and shortcut close so the same session remains open.
pub(crate) fn background(window: &mut Window, cx: &mut App) -> bool {
    let Some(system) = cx.try_global::<System>() else {
        return false;
    };
    let close_to_tray =
        settings::os_preferences(cx).1 && (system.tray_active || system.shortcut_active);
    if !close_to_tray && !must_outlive(window, cx) {
        return false;
    }
    let system = cx.global::<System>();
    if system
        .hidden
        .iter()
        .any(|h| h.handle == window.window_handle())
    {
        return true;
    }
    let Some(mut hidden) = visibility::Hidden::hide(window, cx) else {
        return false;
    };
    hidden.kept = !close_to_tray;
    cx.global_mut::<System>().hidden.push(hidden);
    connections::sync_focus(cx);
    true
}

/// Whether `window` is the only one left and nothing keeps Lunport running without it, so that closing it quits.
pub(crate) fn last_window(window: &Window, cx: &App) -> bool {
    let handle = window.window_handle();
    cx.windows().iter().all(|other| *other == handle) && crate::human_cli::should_quit(cx)
}

/// Whether no window is left but those kept so that the owner could go on serving. Once nobody needs the owner, it may quit.
pub(crate) fn only_kept_windows(cx: &App) -> bool {
    let kept = cx.try_global::<System>().map(|system| &system.hidden);
    cx.windows().iter().all(|window| {
        kept.is_some_and(|hidden| hidden.iter().any(|h| h.kept && h.handle == *window))
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn is_hidden(handle: gpui::AnyWindowHandle, cx: &App) -> bool {
    cx.try_global::<System>()
        .is_some_and(|system| system.hidden.iter().any(|h| h.handle == handle))
}

#[cfg(target_os = "linux")]
pub(crate) fn forget_hidden(handle: gpui::AnyWindowHandle, cx: &mut App) {
    cx.global_mut::<System>()
        .hidden
        .retain(|h| h.handle != handle);
}

pub(crate) fn reveal(window: &mut Window, cx: &mut App) {
    if let Some(index) = cx.try_global::<System>().and_then(|s| {
        s.hidden
            .iter()
            .position(|h| h.handle == window.window_handle())
    }) {
        let system = cx.global_mut::<System>();
        if system.hidden[index].show(window) {
            system.hidden.remove(index);
        }
    }
    cx.activate(true);
    window.activate_window();
}

#[cfg(target_os = "linux")]
pub(crate) fn activate_from_portal(token: String, window: &Window, cx: &mut App) {
    let system = cx.global_mut::<System>();
    if system.activation.is_none() {
        system.activation = wayland::activation::Activation::new(window);
    }
    if let Some(activation) = system.activation.as_mut() {
        activation.raise(token, window);
    }
}

pub(crate) fn refresh_login(desired: Option<bool>, cx: &mut App) {
    if !lunport_service::app_profile::CURRENT.allows_os_integrations()
        || !cx.has_global::<System>()
        || cx.global::<System>().login_busy
    {
        return;
    }
    cx.global_mut::<System>().login_busy = true;
    let work = cx
        .background_executor()
        .spawn(async move { lunport_service::desktop_core::system::launch_at_login(desired) });
    cx.spawn(async move |cx| {
        let result = work.await;
        let _ = cx.update(|cx| {
            let system = cx.global_mut::<System>();
            system.login_busy = false;
            match result {
                Ok(on) => {
                    system.login = Some(on);
                    system.login_error = None;
                }
                Err(error) => {
                    system.login = None;
                    system.login_error = Some(message("Could not access the login item: {0}", &[&error]));
                }
            }
            cx.refresh_windows();
        });
    })
    .detach();
    cx.refresh_windows();
}

/// What the Settings window shows of the desktop integration beside the saved preferences: the login item, the system tray and
/// the quick-connect shortcut, and what went wrong with them.
pub(crate) struct Integration {
    /// Whether Lunport opens at login, while that is known.
    pub login: Option<bool>,
    pub login_busy: bool,
    /// The tray icon was made, but the desktop panel shows no system tray.
    pub tray_missing: bool,
    /// The shortcut the desktop portal assigned to quick connect.
    pub portal_trigger: Option<String>,
    pub errors: Vec<String>,
}

pub(crate) fn integration(cx: &App) -> Option<Integration> {
    let system = cx.try_global::<System>()?;
    Some(Integration {
        login: system.login,
        login_busy: system.login_busy,
        tray_missing: system.tray_created && !system.panel_available,
        #[cfg(target_os = "linux")]
        portal_trigger: system.portal_trigger.clone(),
        #[cfg(not(target_os = "linux"))]
        portal_trigger: None,
        errors: [
            &system.tray_error,
            &system.shortcut_error,
            &system.login_error,
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect(),
    })
}

/// Saves the tray, close and shortcut preferences, keeping what could not be applied for the Settings window to show.
pub(crate) fn set_preferences(tray: bool, close: bool, hotkey: bool, cx: &mut App) {
    if let Err(error) = settings::set_os_preferences(tray, close, hotkey, cx)
        && cx.has_global::<System>()
    {
        cx.global_mut::<System>().tray_error = Some(error);
    }
    cx.refresh_windows();
}
