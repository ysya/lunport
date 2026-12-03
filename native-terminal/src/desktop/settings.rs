mod appearance;
mod preferences;
#[cfg(feature = "owned-core")]
pub(crate) use preferences::external_terminal;
#[cfg(feature = "owned-core")]
mod tools;

use super::paint::TerminalStyle;
use gpui::{
    AnyWindowHandle, App, Bounds, ClickEvent, Context, FocusHandle, Global, KeyBinding,
    SharedString, TitlebarOptions, Window, WindowAppearance, WindowBounds, WindowOptions, actions,
    div, prelude::*, px, rgb, size,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    System,
    Light,
    Dark,
}

impl Mode {
    fn dark(self, system: WindowAppearance) -> bool {
        match self {
            Self::Light => false,
            Self::Dark => true,
            Self::System => matches!(
                system,
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Preferences {
    mode: Mode,
    font_size: u8,
    history_mib: u8,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            mode: Mode::System,
            font_size: 14,
            history_mib: 8,
        }
    }
}

struct Settings {
    prefs: Preferences,
    system: WindowAppearance,
    system_reduced_motion: bool,
    window: Option<AnyWindowHandle>,
    document: preferences::Document,
    notice: Option<String>,
    #[cfg(feature = "owned-core")]
    load_error: Option<String>,
    #[cfg(feature = "owned-core")]
    owner: Option<std::sync::Arc<lunport_service::desktop_core::DesktopCore>>,
    about: String,
}

impl Global for Settings {}

#[derive(Clone, Copy)]
pub(crate) struct Palette {
    pub background: u32,
    pub surface: u32,
    pub text: u32,
    pub muted: u32,
    pub border: u32,
    pub selected: u32,
    pub hover: u32,
    pub error: u32,
}

/// The owner of the active library, when this desktop is one.
#[cfg(feature = "owned-core")]
pub(crate) fn owner(cx: &App) -> Option<std::sync::Arc<lunport_service::desktop_core::DesktopCore>> {
    cx.global::<Settings>().owner.clone()
}

pub(crate) fn palette(cx: &App) -> Palette {
    let (preset, dark) = appearance::current(cx);
    appearance::palette(preset, dark)
}

pub(crate) fn terminal_style(cx: &App) -> TerminalStyle {
    let (preset, dark) = appearance::current(cx);
    TerminalStyle::from_preset(
        f32::from(cx.global::<Settings>().prefs.font_size),
        dark,
        preset,
    )
}

pub(crate) fn cursor_blinks(cx: &App) -> bool {
    let s = cx.global::<Settings>();
    appearance::blink_enabled(
        s.document.values.terminal_cursor_blink.unwrap_or(true),
        s.document.values.motion.as_deref(),
        s.system_reduced_motion,
    )
}

#[cfg(feature = "owned-core")]
pub(crate) fn set_system_motion(reduced: bool, cx: &mut App) {
    let settings = cx.global_mut::<Settings>();
    if settings.system_reduced_motion != reduced {
        settings.system_reduced_motion = reduced;
        cx.refresh_windows();
    }
}

/// GTK's animation setting on Linux, which the desktop portal's own setting adds to.
#[cfg(all(feature = "owned-core", target_os = "linux"))]
pub(crate) fn set_toolkit_motion(reduced: bool, cx: &mut App) {
    appearance::toolkit_motion(reduced, cx);
}

pub(crate) fn confirm_terminal_close(cx: &App) -> bool {
    cx.global::<Settings>()
        .document
        .values
        .confirm_terminal_close
        .unwrap_or(true)
}

#[cfg(feature = "owned-core")]
pub(crate) fn show_host_tags(cx: &App) -> bool {
    cx.global::<Settings>()
        .document
        .values
        .show_host_tags
        .unwrap_or(true)
}

/// Whether an SSH terminal whose connection dropped connects again without being asked.
pub(crate) fn auto_reconnect(cx: &App) -> bool {
    cx.global::<Settings>()
        .document
        .values
        .terminal_auto_reconnect
        .unwrap_or(true)
}

fn ui_font_size(cx: &App) -> u8 {
    cx.global::<Settings>()
        .document
        .values
        .font_size
        .unwrap_or(15)
}

pub(crate) fn history_budget(cx: &App) -> usize {
    usize::from(cx.global::<Settings>().prefs.history_mib) * 1024 * 1024
}

fn refresh(cx: &mut App) {
    #[cfg(feature = "owned-core")]
    {
        let settings = cx.global::<Settings>();
        let mode = if settings.prefs.mode.dark(settings.system) {
            gpui_component::ThemeMode::Dark
        } else {
            gpui_component::ThemeMode::Light
        };
        let (preset, dark) = appearance::current(cx);
        let size = ui_font_size(cx);
        gpui_component::Theme::change(mode, None, cx);
        appearance::apply_components(preset, dark, cx);
        cx.global_mut::<gpui_component::Theme>().font_size = px(f32::from(size));
    }
    #[cfg(not(feature = "owned-core"))]
    {
        let size = px(f32::from(ui_font_size(cx)));
        cx.defer(move |cx| {
            for handle in cx.windows() {
                let _ = handle.update(cx, |_, window, _| window.set_rem_size(size));
            }
            cx.refresh_windows();
        });
    }
    #[cfg(feature = "owned-core")]
    cx.refresh_windows();
}

pub(crate) fn watch_window(window: &Window) {
    window
        .observe_window_appearance(|window, cx| {
            #[cfg(not(feature = "owned-core"))]
            {
                window.set_rem_size(px(f32::from(ui_font_size(cx))));
                window.refresh();
            }
            let appearance = window.appearance();
            let settings = cx.global_mut::<Settings>();
            if settings.system != appearance {
                settings.system = appearance;
                if settings.prefs.mode == Mode::System {
                    refresh(cx);
                }
            }
        })
        .detach();
}

actions!(
    native_settings,
    [
        OpenSettings,
        CloseSettings,
        NextControl,
        PreviousControl,
        ActivateChoice
    ]
);

pub(crate) fn init(_source: &crate::workspace::Source, cx: &mut App) {
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../../../src-tauri/tauri.conf.json"))
            .expect("embedded product configuration must be valid");
    #[cfg(feature = "owned-core")]
    let product = lunport_service::identity::current().product_name;
    #[cfg(not(feature = "owned-core"))]
    let product_config = if cfg!(any(debug_assertions, feature = "development-profile")) {
        serde_json::from_str(include_str!("../../../src-tauri/tauri.dev.conf.json"))
            .expect("configured Development identity")
    } else {
        config.clone()
    };
    #[cfg(not(feature = "owned-core"))]
    let product = product_config["productName"]
        .as_str()
        .expect("configured product name");
    let version = config["version"]
        .as_str()
        .expect("configured product version");
    cx.set_global(Settings {
        prefs: Preferences::default(),
        system_reduced_motion: false,
        document: Default::default(),
        notice: None,
        #[cfg(feature = "owned-core")]
        load_error: None,
        #[cfg(feature = "owned-core")]
        owner: match _source {
            crate::workspace::Source::Owned { core, .. } => Some(core.clone()),
            _ => None,
        },
        system: cx.window_appearance(),
        window: None,
        about: format!("{product} · Version {version}"),
    });
    #[cfg(feature = "owned-core")]
    preferences::load(cx);
    refresh(cx);
    let (open_key, close_key) = if cfg!(target_os = "macos") {
        ("cmd-,", "cmd-w")
    } else {
        ("ctrl-,", "ctrl-w")
    };
    #[cfg(all(
        feature = "owned-core",
        any(target_os = "macos", target_os = "linux", windows)
    ))]
    appearance::watch_motion(cx);
    cx.bind_keys([
        KeyBinding::new(open_key, OpenSettings, None),
        KeyBinding::new(close_key, CloseSettings, Some("Settings")),
        KeyBinding::new("enter", ActivateChoice, Some("SettingsChoice")),
        KeyBinding::new("space", ActivateChoice, Some("SettingsChoice")),
        KeyBinding::new("tab", NextControl, Some("Settings")),
        KeyBinding::new("shift-tab", PreviousControl, Some("Settings")),
    ]);
    cx.on_action(|_: &OpenSettings, cx| open(cx));
}

/// The record of what AI clients did, as a page for the library window.
#[cfg(feature = "owned-core")]
pub(crate) fn activity_page(window: &mut Window, cx: &mut App) -> gpui::AnyView {
    tools::activity_page(window, cx)
}

/// The Settings window in the state the preview names after `settings`.
#[cfg(all(debug_assertions, feature = "owned-core"))]
pub(crate) fn preview(_state: &str, cx: &mut App) {
    open(cx);
}

pub(crate) fn open(cx: &mut App) {
    #[cfg(feature = "owned-core")]
    crate::system::refresh_login(None, cx);
    // Let the input event release its window before trying to raise that same window.
    cx.defer(|cx| {
        if let Some(handle) = cx.global::<Settings>().window
            && handle
                .update(cx, |_, window, _| {
                    if !window.is_window_active() {
                        window.activate_window();
                    }
                })
                .is_ok()
        {
            return;
        }
        let display = cx.active_window().and_then(|handle| {
            handle
                .update(cx, |_, window, cx| window.display(cx).map(|d| d.id()))
                .ok()
                .flatten()
        });
        let bounds = Bounds::centered(display, size(px(540.), px(425.)), cx);
        match cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                display_id: display,
                window_min_size: Some(size(px(420.), px(300.))),
                titlebar: Some(TitlebarOptions {
                    title: Some("Settings".into()),
                    ..Default::default()
                }),
                ..crate::window_options()
            },
            |window, cx| {
                window.set_window_title("Settings");
                watch_window(window);
                let view = cx.new(|cx| {
                    let focus = cx.focus_handle();
                    focus.focus(window);
                    SettingsView {
                        focus,
                        show_theme_credits: false,
                        #[cfg(feature = "owned-core")]
                        tools: cx
                            .global::<Settings>()
                            .owner
                            .is_some()
                            .then(|| cx.new(tools::Tools::new)),
                        #[cfg(feature = "owned-core")]
                        updates: cx
                            .global::<Settings>()
                            .owner
                            .is_some()
                            .then(|| cx.new(crate::updates::UpdatePanel::new)),
                    }
                });
                #[cfg(feature = "owned-core")]
                {
                    cx.new(|cx| gpui_component::Root::new(view, window, cx))
                }
                #[cfg(not(feature = "owned-core"))]
                {
                    view
                }
            },
        ) {
            Ok(handle) => cx.global_mut::<Settings>().window = Some(handle.into()),
            Err(error) => eprintln!("Could not open Settings: {error}"),
        }
    });
}

struct SettingsView {
    focus: FocusHandle,
    show_theme_credits: bool,
    #[cfg(feature = "owned-core")]
    updates: Option<gpui::Entity<crate::updates::UpdatePanel>>,
    #[cfg(feature = "owned-core")]
    tools: Option<gpui::Entity<tools::Tools>>,
}

fn choice(
    label: &'static str,
    selected: bool,
    colors: Palette,
    activate: impl Fn(&mut App) + 'static,
) -> impl IntoElement {
    let activate = std::rc::Rc::new(activate);
    let click = activate.clone();
    div()
        .key_context("SettingsChoice")
        .id(label)
        .tab_index(0)
        .cursor_pointer()
        .rounded_md()
        .px_3()
        .py_1()
        .border_1()
        .border_color(rgb(colors.border))
        .bg(rgb(if selected {
            colors.selected
        } else {
            colors.surface
        }))
        .hover(move |d| d.bg(rgb(colors.hover)))
        .focus(move |d| d.border_color(rgb(colors.text)))
        .on_action(move |_: &ActivateChoice, _, cx| activate(cx))
        .on_click(move |event, _, cx| {
            if matches!(event, ClickEvent::Mouse(_)) {
                click(cx);
            }
        })
        .child(label)
}

fn row(label: &'static str, controls: impl IntoElement, colors: Palette) -> impl IntoElement {
    div()
        .id(label)
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .py_2()
        .border_b_1()
        .border_color(rgb(colors.border))
        .child(label)
        .child(controls)
}

impl SettingsView {
    fn change(cx: &mut App, edit: impl FnOnce(&mut preferences::Values)) {
        if let Err(error) = preferences::change(cx, edit) {
            cx.global_mut::<Settings>().notice = Some(error);
            cx.refresh_windows();
        }
    }
}

impl Render for SettingsView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = palette(cx);
        let prefs = cx.global::<Settings>().prefs;
        let about = SharedString::from(cx.global::<Settings>().about.clone());
        let mut modes = div().flex().gap_1();
        for (label, mode) in [
            ("System", Mode::System),
            ("Light", Mode::Light),
            ("Dark", Mode::Dark),
        ] {
            modes = modes.child(choice(label, prefs.mode == mode, colors, move |cx| {
                Self::change(cx, |v| v.theme = Some(mode));
            }));
        }
        let values = &cx.global::<Settings>().document.values;
        let selected = appearance::current(cx).0;
        let mut themes = div().flex().flex_wrap().gap_1();
        for (id, preset) in lunport_terminal_replay::colors::presets() {
            themes = themes.child(choice(
                &preset.name,
                std::ptr::eq(selected, preset),
                colors,
                move |cx| {
                    Self::change(cx, |v| v.color_theme = Some(id.into()));
                },
            ));
        }
        let reduced = values.motion.as_deref() == Some("reduced");
        let motion = div()
            .flex()
            .gap_1()
            .child(choice("System", !reduced, colors, |cx| {
                Self::change(cx, |v| v.motion = Some("system".into()))
            }))
            .child(choice("Reduced", reduced, colors, |cx| {
                Self::change(cx, |v| v.motion = Some("reduced".into()))
            }));
        let tags = values.show_host_tags.unwrap_or(true);
        let host_tags = choice(if tags { "On" } else { "Off" }, tags, colors, move |cx| {
            Self::change(cx, |v| v.show_host_tags = Some(!tags))
        });
        let blink = values.terminal_cursor_blink.unwrap_or(true);
        let cursor = choice(if blink { "On" } else { "Off" }, blink, colors, move |cx| {
            Self::change(cx, |v| v.terminal_cursor_blink = Some(!blink))
        });
        let view = cx.weak_entity();
        let credits = choice(
            "Theme credits",
            self.show_theme_credits,
            colors,
            move |cx| {
                let _ = view.update(cx, |view, cx| {
                    view.show_theme_credits = !view.show_theme_credits;
                    cx.notify();
                });
            },
        );
        let ui_size = ui_font_size(cx);
        let mut ui_sizes = div().flex().gap_1();
        for (label, size) in [("13", 13), ("14", 14), ("15", 15), ("16", 16), ("17", 17)] {
            ui_sizes = ui_sizes.child(choice(label, size == ui_size, colors, move |cx| {
                Self::change(cx, |v| v.font_size = Some(size));
            }));
        }
        let confirm = confirm_terminal_close(cx);
        let confirm_close = choice(
            if confirm { "On" } else { "Off" },
            confirm,
            colors,
            move |cx| {
                Self::change(cx, |v| v.confirm_terminal_close = Some(!confirm));
            },
        );
        let reconnects = auto_reconnect(cx);
        let reconnect = choice(
            if reconnects { "On" } else { "Off" },
            reconnects,
            colors,
            move |cx| {
                Self::change(cx, |v| v.terminal_auto_reconnect = Some(!reconnects));
            },
        );
        let font = div()
            .flex()
            .items_center()
            .gap_2()
            .when(prefs.font_size > 10, |d| {
                d.child(choice("−", false, colors, move |cx| {
                    let size = prefs.font_size.saturating_sub(1).max(10);
                    Self::change(cx, |v| v.terminal_font_size = Some(size));
                }))
            })
            .child(format!("{} px", prefs.font_size))
            .when(prefs.font_size < 24, |d| {
                d.child(choice("+", false, colors, move |cx| {
                    let size = (prefs.font_size + 1).min(24);
                    Self::change(cx, |v| v.terminal_font_size = Some(size));
                }))
            });
        let mut history = div().flex().gap_1();
        for (label, mib) in [("1 MiB", 1), ("4 MiB", 4), ("8 MiB", 8)] {
            history = history.child(choice(label, prefs.history_mib == mib, colors, move |cx| {
                Self::change(cx, |v| v.scrollback_mib = Some(mib));
            }));
        }
        let body = div()
            .id("settings-content")
            .size_full()
            .overflow_y_scroll()
            .p_5()
            .bg(rgb(colors.background))
            .text_color(rgb(colors.text))
            .text_sm()
            .key_context("Settings")
            .track_focus(&self.focus)
            .on_action(|_: &CloseSettings, window, _| window.remove_window())
            .on_action(|_: &NextControl, window, _| window.focus_next())
            .on_action(|_: &PreviousControl, window, _| window.focus_prev())
            .child(div().text_lg().child("Appearance"))
            .child(row("Color mode", modes, colors))
            .child(row("Interface text size (px)", ui_sizes, colors))
            .child(row("Color theme", themes, colors))
            .child(credits)
            .when(self.show_theme_credits, |d| {
                d.child(
                    div()
                        .text_sm()
                        .child(include_str!("../../../src/lib/theme-notices.txt")),
                )
            })
            .child(row("Motion", motion, colors))
            .child(row("Show tags in host list", host_tags, colors))
            .child(div().mt_4().text_lg().child("Terminal"))
            .child(row("Font size", font, colors))
            .child(row("Blink cursor", cursor, colors))
            .child(row("Scrollback per new terminal", history, colors))
            .child(row(
                "Confirm before closing a terminal",
                confirm_close,
                colors,
            ))
            .child(row("Automatically reconnect", reconnect, colors))
            .when_some(cx.global::<Settings>().notice.clone(), |d, notice| {
                d.child(div().mt_2().text_color(rgb(colors.error)).child(notice))
            });
        #[cfg(feature = "owned-core")]
        let body = body
            .when(self.updates.is_some(), |d| {
                d.child(crate::system::controls(cx))
            })
            .when_some(self.updates.clone(), |d, panel| {
                d.child(div().mt_4().text_lg().child("Updates"))
                    .child(panel)
            });
        #[cfg(feature = "owned-core")]
        let body = body.when_some(self.tools.clone(), |d, tools| d.child(tools));
        let body = body
            .child(div().mt_4().text_lg().child("About"))
            .child(div().mt_1().text_color(rgb(colors.muted)).child(about));
        #[cfg(all(feature = "owned-core", target_os = "macos"))]
        let body = body.children(crate::installation::settings_entry(cx));
        body
    }
}

#[cfg(feature = "owned-core")]
pub(crate) fn update_preferences(cx: &App) -> (bool, &'static str) {
    let values = &cx.global::<Settings>().document.values;
    (
        values.auto_check_updates.unwrap_or(true),
        match values.update_channel.unwrap_or_default() {
            preferences::Channel::Stable => "stable",
            preferences::Channel::Beta => "beta",
        },
    )
}

#[cfg(feature = "owned-core")]
pub(crate) fn set_auto_check(automatic: bool, cx: &mut App) -> Result<(), String> {
    preferences::change(cx, |values| values.auto_check_updates = Some(automatic))
}

#[cfg(feature = "owned-core")]
pub(crate) fn set_update_channel(channel: &str, cx: &mut App) -> Result<(), String> {
    let channel = match channel {
        "stable" => preferences::Channel::Stable,
        "beta" => preferences::Channel::Beta,
        _ => return Err("Unknown update channel.".into()),
    };
    preferences::change(cx, |values| values.update_channel = Some(channel))
}

#[cfg(feature = "owned-core")]
pub(crate) fn os_preferences(cx: &App) -> (bool, bool, bool) {
    let values = &cx.global::<Settings>().document.values;
    (
        values.tray_visible.unwrap_or(true),
        values.close_to_tray.unwrap_or(false),
        values.global_hotkey.unwrap_or(false),
    )
}

#[cfg(feature = "owned-core")]
pub(crate) fn set_os_preferences(
    tray: bool,
    close: bool,
    hotkey: bool,
    cx: &mut App,
) -> Result<(), String> {
    let current = os_preferences(cx);
    preferences::change(cx, |values| {
        if current.0 != tray {
            values.tray_visible = Some(tray);
        }
        if current.1 != close {
            values.close_to_tray = Some(close);
        }
        if current.2 != hotkey {
            values.global_hotkey = Some(hotkey);
        }
    })
}

/// The AI access page of `core`, after it turned access on, allowed the first host and saved a transfer limit as the page does.
#[cfg(feature = "owned-core")]
pub(crate) fn smoke_ai_access(
    core: std::sync::Arc<lunport_service::desktop_core::DesktopCore>,
    window: &mut Window,
    cx: &mut App,
) -> gpui::AnyView {
    tools::smoke_ai_access(core, window, cx)
}

/// Exercise the same shortcuts and controls as a desktop user in the synthetic workspace.
pub(crate) fn smoke(window: &mut Window, cx: &mut App) {
    let key = if cfg!(target_os = "macos") {
        "cmd-,"
    } else {
        "ctrl-,"
    };
    assert!(window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx));
    cx.defer(move |cx| {
        let settings = cx.global::<Settings>().window.expect("Settings opened from the workspace");
        settings.update(cx, |_, window, _| {
            window.on_next_frame(move |window, cx| {
                for _ in 0..2 {
                    assert!(window.dispatch_keystroke(gpui::Keystroke::parse("tab").unwrap(), cx));
                }
                assert!(window.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(), cx));
                assert_eq!(cx.global::<Settings>().prefs.mode, Mode::Light);
                assert_eq!(terminal_style(cx).background, 0xf6f7f9);
                assert!(window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx));
                cx.defer(move |cx| {
                    assert!(cx.global::<Settings>().window == Some(settings), "reuse the Settings window");
                    settings.update(cx, |_, window, cx| {
                        let close = if cfg!(target_os = "macos") { "cmd-w" } else { "ctrl-w" };
                        assert!(window.dispatch_keystroke(gpui::Keystroke::parse(close).unwrap(), cx));
                    }).unwrap();
                    cx.defer(move |cx| {
                        assert!(!cx.windows().contains(&settings));
                        println!("Opened Settings from the workspace, selected Light with the keyboard, raised the same settings window and closed it independently.");
                        cx.quit();
                    });
                });
            });
        }).unwrap();
    });
}
