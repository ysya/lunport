//! The categories whose preferences this window keeps itself: General, Appearance, Terminal, Connections, and About.
use crate::i18n::{message, tr};
use super::{Mode, Settings, SettingsView, appearance, frame, frame::Activate, preferences::TerminalMode};
use crate::ui;
use gpui::{
    AnyElement, App, Context, Div, FontWeight, Window, div, prelude::*, px, relative, rems,
};
use gpui_component::{ActiveTheme, select::Select};
use lunport_terminal_replay::colors::{Preset, preset};
use std::rc::Rc;

/// The color themes in the order the web interface offers them.
const THEMES: [&str; 12] = [
    "lunport",
    "nord",
    "dracula",
    "catppuccin",
    "tokyo-night",
    "solarized",
    "one-dark-pro",
    "github",
    "gruvbox",
    "rose-pine",
    "everforest",
    "kanagawa",
];

/// The line under a color theme's name.
fn theme_description(id: &str) -> String {
    static PRESETS: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    PRESETS
        .get_or_init(|| {
            serde_json::from_str(include_str!("../../../../src/lib/color-presets.json"))
                .expect("valid built-in color themes")
        })
        .get(id)
        .and_then(|theme| theme["description"].as_str())
        .map(tr)
        .unwrap_or_default()
        .to_owned()
}

/// The product's own words, as the web interface's About shows them.
pub(super) fn product() -> &'static serde_json::Value {
    static PRODUCT: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    PRODUCT.get_or_init(|| {
        serde_json::from_str(include_str!("../../../../src/brand/product.json"))
            .expect("product metadata")
    })
}

fn activate(change: impl Fn(&mut App) + 'static) -> Activate {
    Rc::new(move |_, cx| change(cx))
}

/// A switch that saves `edit` with the value it is turned to.
fn preference_switch(
    id: &'static str,
    on: bool,
    edit: impl Fn(&mut super::preferences::Values, bool) + 'static,
    cx: &App,
) -> AnyElement {
    frame::switch(
        id,
        on,
        false,
        move |_, cx| SettingsView::change(cx, |values| edit(values, !on)),
        cx,
    )
}

impl SettingsView {
    pub(super) fn appearance_pane(&mut self, cx: &mut Context<Self>) -> Div {
        let prefs = cx.global::<Settings>().prefs;
        let modes = frame::segmented(
            "settings-mode",
            [
                ("monitor", tr("System"), Mode::System),
                ("sun", tr("Light"), Mode::Light),
                ("moon", tr("Dark"), Mode::Dark),
            ]
            .into_iter()
            .map(|(icon, label, mode)| {
                (
                    icon,
                    label,
                    prefs.mode == mode,
                    activate(move |cx| Self::change(cx, |v| v.theme = Some(mode))),
                )
            })
            .collect(),
            cx,
        );
        let display = frame::section(tr("Display"), None, cfg!(feature = "owned-core"), cx)
            .child(frame::group(
                [
                    frame::row(
                        tr("Color mode"),
                        Some(tr("System follows your OS appearance.").into()),
                        modes,
                        cx,
                    ),
                    frame::row(
                        tr("Text size"),
                        Some(tr("Scales the interface. Adjust terminal text separately in Terminal.").into()),
                        frame::select_size(Select::new(&self.text_size)),
                        cx,
                    ),
                    frame::row(
                        tr("Motion"),
                        Some(tr("System follows your OS preference for reduced motion.").into()),
                        frame::select_size(Select::new(&self.motion)),
                        cx,
                    ),
                ],
                cx,
            ));
        let pane = frame::pane();
        #[cfg(not(feature = "owned-core"))]
        let pane = pane.child(language_section(&self.language, cx));
        pane.child(display)
    }

    pub(super) fn terminal_pane(&mut self, window: &Window, cx: &mut Context<Self>) -> Div {
        let mode = cx.global::<Settings>().document.values.terminal_mode.unwrap_or_default();
        let modes = frame::segmented(
            "terminal-mode",
            [
                ("monitor", tr("Follow app"), TerminalMode::App),
                ("sun", tr("Light"), TerminalMode::Light),
                ("moon", tr("Dark"), TerminalMode::Dark),
            ]
            .into_iter()
            .map(|(icon, label, value)| {
                (icon, label, mode == value, activate(move |cx| {
                    Self::change(cx, |v| v.terminal_mode = Some(value))
                }))
            })
            .collect(),
            cx,
        );
        let view = cx.weak_entity();
        let credits = frame::disclosure(
            "theme-credits",
            tr("Theme credits"),
            self.show_theme_credits,
            move |_, cx| {
                let _ = view.update(cx, |view, cx| {
                    view.show_theme_credits = !view.show_theme_credits;
                    cx.notify();
                });
            },
            cx,
        );
        let muted = cx.theme().muted_foreground;
        let (palette, dark) = appearance::terminal(cx);
        let choose = ui::small_button("choose-theme", None,
            if self.show_themes { tr("Hide palettes") } else { tr("Change palette…") })
            .outline().on_click(cx.listener(|this, _, _, cx| {
                this.show_themes = !this.show_themes;
                cx.notify();
            }));
        let color_theme = frame::section(tr("Terminal theme"), None, true, cx)
            .child(frame::group(
                [
                    frame::row(tr("Color mode"), None, modes, cx),
                    frame::row(
                        tr("Terminal text size"),
                        None,
                        frame::select_size(Select::new(&self.terminal_size)),
                        cx,
                    ),
                ],
                cx,
            ))
            .child(
                div().mt(rems(0.75)).flex().flex_wrap().items_center().gap(rems(0.8))
                    .child(div().w(rems(12.)).rounded(rems(0.5)).border_1().border_color(cx.theme().border).overflow_hidden()
                        .child(theme_preview(palette, dark, cx.theme().border, cx)))
                    .child(div().flex_1().min_w(rems(6.)).text_size(rems(0.875))
                        .font_weight(FontWeight::MEDIUM).child(palette.name.clone()))
                    .child(choose),
            )
            .when(self.show_themes, |section| section.child(theme_picker(window, cx)))
            .child(
                div()
                    .mt(rems(0.9))
                    .flex()
                    .flex_col()
                    .text_size(rems(0.7))
                    .text_color(muted)
                    .child(credits)
                    .when(self.show_theme_credits, |details| {
                        details.child(
                            div()
                                .id("theme-notices")
                                .max_h(rems(12.))
                                .overflow_y_scroll()
                                .mt(rems(0.6))
                                .text_size(rems(0.65))
                                .line_height(relative(1.6))
                                .child(include_str!("../../../../src/lib/theme-notices.txt")),
                        )
                    }),
            );
        let blink = cx.global::<Settings>().document.values.terminal_cursor_blink.unwrap_or(true);
        let confirm = super::confirm_terminal_close(cx);
        let reconnects = super::auto_reconnect(cx);
        let terminal = frame::section(
            tr("Sessions"),
            Some(tr("Search with ⌘F / Ctrl+F, switch sessions with Ctrl+Tab, and zoom with ⌘ / Ctrl + or −.")),
            false,
            cx,
        )
        .child(frame::group(
            [
                frame::row(
                    tr("Blink cursor"),
                    Some(tr("Reduced-motion preferences take priority.").into()),
                    preference_switch("set-terminal-cursor", blink, |v, on| v.terminal_cursor_blink = Some(on), cx),
                    cx,
                ),
                frame::row(
                    tr("Confirm before closing a terminal"),
                    Some(tr("Ask before closing, disconnecting or reconnecting a connected or connecting in-app session.").into()),
                    preference_switch(
                        "set-terminal-close-confirmation",
                        confirm,
                        |v, on| v.confirm_terminal_close = Some(on),
                        cx,
                    ),
                    cx,
                ),
                frame::row(
                    tr("Scrollback per new terminal"),
                    Some(tr("How much output a terminal opened from now on keeps to scroll back through.").into()),
                    frame::select_size(Select::new(&self.scrollback)),
                    cx,
                ),
                frame::row(
                    tr("Automatically reconnect"),
                    Some(tr("Connect an SSH terminal again when its connection drops.").into()),
                    preference_switch(
                        "set-terminal-reconnect",
                        reconnects,
                        |v, on| v.terminal_auto_reconnect = Some(on),
                        cx,
                    ),
                    cx,
                ),
            ],
            cx,
        ))
        .child(frame::footnote(
            tr("Switching tabs keeps SSH connected. Closing a tab, quitting or installing an update ends its session. Reconnect starts a new shell."),
            cx,
        ).mt(rems(0.75)));
        frame::pane().child(color_theme).child(terminal)
    }

    #[cfg(feature = "owned-core")]
    pub(super) fn connections_pane(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        if let Some(tools) = self.tools.clone() {
            return frame::pane()
                .child(tools.update(cx, |tools, cx| tools.terminal_section(window, cx)))
                .children(tools.update(cx, |tools, cx| tools.file_transfers_section(window, cx)))
                .child(tools.update(cx, |tools, cx| tools.known_hosts_section(cx)));
        }
        frame::pane()
    }

    pub(super) fn about_pane(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let (name, version) = super::product_version(cx);
        let product = product();
        let theme = cx.theme();
        let (muted, primary) = (theme.muted_foreground, theme.primary);
        let brand = div()
            .flex()
            .items_center()
            .gap(rems(1.))
            .child(
                div()
                    .size(rems(4.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(rems(1.))
                    .bg(ui::mix(primary, gpui::transparent_black(), 0.1))
                    .child(ui::icon("lunport").size(rems(2.5)).text_color(primary)),
            )
            .child(
                div()
                    .child(
                        div()
                            .text_size(rems(1.25))
                            .line_height(relative(1.4))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(name),
                    )
                    .child(
                        div()
                            .mt(rems(0.25))
                            .text_size(rems(0.875))
                            .text_color(muted)
                            .child(tr(product["tagline"].as_str().unwrap_or_default()).to_owned()),
                    )
                    .child(
                        div()
                            .mt(rems(0.25))
                            .text_size(rems(0.75))
                            .text_color(muted)
                            .child(message("Version {0}", &[&version])),
                    ),
            );
        let repository = product["repository"].as_str().unwrap_or_default().to_owned();
        let links = [
            (tr("Project"), tr("Source code and the getting started guide."), "GitHub", ""),
            (tr("Release notes"), tr("Changes and downloads for each version."), tr("View releases"), "/releases"),
            (tr("Report an issue"), tr("Share a problem or suggest an improvement."), tr("Open issues"), "/issues"),
            (
                tr("License"),
                product["license"].as_str().unwrap_or_default(),
                tr("View license"),
                "/blob/main/LICENSE",
            ),
        ]
        .map(|(label, description, button, page)| {
            let url = format!("{repository}{page}");
            frame::row(
                label,
                Some(description.to_owned().into()),
                ui::small_button(gpui::ElementId::Name(format!("about-{button}").into()), None, button)
                    .outline()
                    .child(ui::icon("external-link").size(rems(0.875)))
                    .on_click(move |_, _, cx| cx.open_url(&url)),
                cx,
            )
        });
        let view = cx.weak_entity();
        let credits = frame::disclosure(
            "terminal-credits",
            tr("Terminal credits and licenses"),
            self.show_terminal_credits,
            move |_, cx| {
                let _ = view.update(cx, |view, cx| {
                    view.show_terminal_credits = !view.show_terminal_credits;
                    cx.notify();
                });
            },
            cx,
        );
        #[cfg_attr(not(feature = "owned-core"), allow(unused_mut))]
        let mut pane = div()
            .flex()
            .flex_col()
            .gap(rems(1.5))
            .child(brand)
            .child(
                div()
                    .max_w(rems(32.))
                    .text_size(rems(0.875))
                    .line_height(relative(1.625))
                    .text_color(muted)
                    .child(tr(product["description"].as_str().unwrap_or_default()).to_owned()),
            );
        #[cfg(feature = "owned-core")]
        if let Some(tools) = self.tools.clone() {
            pane = pane.children(tools.update(cx, |tools, cx| tools.installation(window, cx)));
        }
        let _ = window;
        pane.child(
            frame::section(tr("Project & support"), None, false, cx).child(frame::group(links, cx)),
        )
        .child(frame::footnote(
            product["copyright"].as_str().unwrap_or_default().to_owned(),
            cx,
        ))
        .child(
            div()
                .flex()
                .flex_col()
                .text_size(rems(0.75))
                .text_color(muted)
                .child(credits)
                .when(self.show_terminal_credits, |details| {
                    details.child(
                        div()
                            .id("terminal-notices")
                            .max_h(rems(16.))
                            .overflow_y_scroll()
                            .mt(rems(0.75))
                            .text_size(px(11.))
                            .child(include_str!("../../../../src/lib/terminal-notices.txt")),
                    )
                }),
        )
    }
}

/// Keep the samples readable at the minimum window size and larger UI text sizes.
fn theme_columns(width_rem: f32) -> u16 {
    let available = width_rem - frame::NAVIGATION_WIDTH - 3.;
    ((available + 0.7) / 12.).floor().clamp(1., 3.) as u16
}

fn theme_picker(window: &Window, cx: &App) -> Div {
    let (selected, dark) = appearance::terminal(cx);
    let theme = cx.theme();
    let (border, card, primary, muted, hover) = (
        theme.border,
        theme.group_box,
        theme.primary,
        theme.muted_foreground,
        theme.muted_foreground,
    );
    let ring = theme.ring;
    div()
        .flex_none()
        .mt(rems(1.))
        .grid()
        .grid_cols(theme_columns(window.viewport_size().width / window.rem_size()))
        .gap(rems(0.7))
        .children(THEMES.into_iter().map(move |id| {
            let palette = preset(Some(id));
            let chosen = std::ptr::eq(selected, palette);
            frame::choice(
                gpui::ElementId::Name(format!("color-theme-{id}").into()),
                activate(move |cx| SettingsView::change(cx, |v| v.color_theme = Some(id.into()))),
            )
            .relative()
            .min_w_0()
            .overflow_hidden()
            .border_1()
            .rounded(rems(0.5))
            .bg(card)
            .when(chosen, |option| {
                option.border_color(primary).shadow(vec![gpui::BoxShadow {
                    color: primary,
                    offset: gpui::point(px(0.), px(0.)),
                    blur_radius: px(0.),
                    spread_radius: px(1.),
                }])
            })
            .when(!chosen, |option| {
                option
                    .border_color(border)
                    .hover(move |option| option.border_color(hover))
                    .focus(move |option| option.border_color(ring))
            })
            .child(theme_preview(palette, dark, border, cx))
            .children(frame::search_marker(id, true, cx))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(rems(0.4))
                    .py(rems(0.6))
                    .px(rems(0.65))
                    .child(
                        div()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(rems(0.15))
                            .child(
                                div()
                                    .text_size(rems(0.8))
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(palette.name.clone()),
                            )
                            .child(
                                div()
                                    .text_size(rems(0.7))
                                    .text_color(muted)
                                    .child(theme_description(id)),
                            ),
                    )
                    .when(chosen, |caption| {
                        caption.child(ui::icon("check").size(rems(1.)).flex_none().text_color(primary))
                    }),
            )
        }))
}

/// Render the same prompt, command and output in each terminal palette.
fn theme_preview(palette: &Preset, dark: bool, line: gpui::Hsla, cx: &App) -> Div {
    let colors = palette.surfaces.get(dark);
    let ansi = palette.ansi.get(dark);
    let token = |index: usize, text: &'static str| {
        div().text_color(gpui::rgb(ansi[index].0)).child(text)
    };
    div()
        .flex()
        .flex_col()
        .gap(rems(0.15))
        .px(rems(0.7))
        .py(rems(0.55))
        .rounded_t(rems(0.45))
        .border_b_1()
        .border_color(line)
        .bg(gpui::rgb(colors.background.0))
        .text_color(gpui::rgb(colors.foreground.0))
        .font_family(ui::mono(cx))
        .text_size(rems(0.78))
        .line_height(relative(1.35))
        .whitespace_nowrap()
        .child(
            div().flex().items_center().gap(rems(0.35))
                .child(token(2, "$"))
                .child("ls")
                .child(token(6, "-F")),
        )
        .child(
            div().flex().gap(rems(0.35))
                .child(token(4, "src/"))
                .child("main.rs"),
        )
        .child(
            div().flex().gap(rems(0.35))
                .child(token(1, "error.log"))
                .child(token(2, "run*")),
        )
}

/// What the switch that keeps Lunport running says under its name. `on` is whether it is on, `reachable` whether the
/// tray icon or the global shortcut is on to bring a window back, and `icon` what the tray icon is called here.
#[cfg(feature = "owned-core")]
fn keep_running_note(on: bool, reachable: bool, icon: &str) -> String {
    match (reachable, on) {
        (true, _) => tr("Closing both windows leaves Lunport, its sessions and its tunnels running.").into(),
        (false, true) => {
            message("Has no effect now: turn on the {0} or the global shortcut, which bring a window back.", &[&icon])
        }
        (false, false) => message("Needs the {0} or the global shortcut, which bring a window back.", &[&icon]),
    }
}

/// The General category: startup and the window, quick connect, and the language.
#[cfg(feature = "owned-core")]
pub(super) fn general(language: &super::Choices<crate::i18n::Language>, cx: &mut App) -> Div {
    let (tray, close, hotkey) = super::os_preferences(cx);
    let integration = crate::system::integration(cx);
    let allowed = lunport_service::app_profile::CURRENT.allows_os_integrations();
    let login = integration.as_ref().and_then(|system| system.login);
    let login_busy = integration.as_ref().is_some_and(|system| system.login_busy);
    let theme = cx.theme();
    let muted = theme.muted_foreground;
    let set = move |next: (bool, bool, bool)| {
        move |_: &mut Window, cx: &mut App| crate::system::set_preferences(next.0, next.1, next.2, cx)
    };
    let mut startup = vec![
        frame::row(
            if cfg!(target_os = "macos") {
                tr("Show menu bar icon")
            } else {
                tr("Show system tray icon")
            },
            None,
            frame::switch("set-tray", tray, false, set((!tray, close, hotkey)), cx),
            cx,
        ),
        frame::row(
            tr("Keep running after closing Connections and Workspace"),
            Some(
                keep_running_note(
                    close,
                    tray || hotkey,
                    if cfg!(target_os = "macos") { tr("menu bar icon") } else { tr("system tray icon") },
                )
                .into(),
            ),
            frame::switch(
                "set-close-to-tray",
                close,
                !(tray || hotkey || close),
                set((tray, !close, hotkey)),
                cx,
            ),
            cx,
        ),
        frame::row(
            tr("Close Workspace when the last tab closes"),
            Some(tr("When off, the empty Workspace stays open.").into()),
            preference_switch(
                "set-close-workspace-on-last-tab",
                super::close_workspace_on_last_tab(cx),
                |v, on| v.close_workspace_on_last_tab = Some(on),
                cx,
            ),
            cx,
        ),
        frame::row(
            tr("Launch at login"),
            Some(if allowed {
                tr("Reflects your system startup settings.").into()
            } else {
                tr("OS startup integration is unavailable in development builds.").into()
            }),
            frame::switch(
                "set-launch-login",
                login == Some(true),
                !allowed || login.is_none() || login_busy,
                move |_, cx| crate::system::refresh_login(login.map(|on| !on), cx),
                cx,
            ),
            cx,
        ),
    ];
    if allowed && login.is_none() && !login_busy {
        startup.push(frame::row(
            tr("Login item status is unknown"),
            None,
            ui::small_button("retry-login-item", None, tr("Retry"))
                .outline()
                .on_click(|_, _, cx| crate::system::refresh_login(None, cx)),
            cx,
        ));
    }
    let mut startup_section = frame::section(tr("Startup & window"), None, false, cx).child(frame::group(startup, cx));
    if let Some(system) = &integration {
        if system.tray_missing {
            startup_section = startup_section.child(
                frame::footnote(tr("The desktop panel is not displaying a system tray."), cx).mt(rems(0.5)),
            );
        }
        for error in &system.errors {
            startup_section = startup_section.child(ui::alert(error.clone(), None, cx).mt(rems(0.5)));
        }
    }
    let shortcut = integration
        .as_ref()
        .and_then(|system| system.portal_trigger.clone())
        .unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                "⌥⌘K".into()
            } else {
                "Ctrl+Alt+K".into()
            }
        });
    let key = div()
        .px(rems(0.375))
        .py(rems(0.125))
        .border_1()
        .border_color(theme.border)
        .rounded(rems(0.25))
        .bg(theme.muted)
        .font_family(ui::mono(cx))
        .text_size(rems(0.75))
        .text_color(muted)
        .child(shortcut);
    let quick = frame::section(
        tr("Quick connect"),
        Some(tr("Brings Lunport to the front with Quick connect open, from any app.")),
        false,
        cx,
    )
    .child(frame::group(
        [frame::row(
            tr("Global quick-connect hotkey"),
            None,
            div()
                .flex()
                .items_center()
                .gap(rems(0.625))
                .child(key)
                .child(frame::switch("set-global-hotkey", hotkey, false, set((tray, close, !hotkey)), cx)),
            cx,
        )],
        cx,
    ));
    frame::pane().child(language_section(language, cx)).child(startup_section).child(quick)
}

fn language_section(language: &super::Choices<crate::i18n::Language>, cx: &mut App) -> Div {
    frame::section(
        tr("Language"),
        Some(tr("Choose the language for Lunport. Terminal output and commands stay unchanged.")),
        true,
        cx,
    )
    .child(frame::group(
        [frame::row(
            tr("Interface language"),
            None,
            frame::select_size(Select::new(language)),
            cx,
        )],
        cx,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "owned-core")]
    #[test]
    fn keeping_lunport_running_says_what_it_needs_and_when_it_has_no_effect() {
        let works = keep_running_note(true, true, "menu bar icon");
        assert_eq!(works, "Closing both windows leaves Lunport, its sessions and its tunnels running.");
        assert_eq!(keep_running_note(false, true, "menu bar icon"), works);
        assert_eq!(
            keep_running_note(true, false, "menu bar icon"),
            "Has no effect now: turn on the menu bar icon or the global shortcut, which bring a window back."
        );
        assert_eq!(
            keep_running_note(false, false, "system tray icon"),
            "Needs the system tray icon or the global shortcut, which bring a window back."
        );
    }

    #[test]
    fn theme_cards_adapt_to_the_settings_width_and_text_size() {
        assert_eq!(theme_columns(900. / 15.), 3);
        assert_eq!(theme_columns(640. / 15.), 2);
        assert_eq!(theme_columns(640. / 17.), 1);
    }

    #[test]
    fn every_color_theme_is_offered_once_with_its_description() {
        let offered: std::collections::BTreeSet<_> = THEMES.into_iter().collect();
        let built_in: std::collections::BTreeSet<_> =
            lunport_terminal_replay::colors::presets().map(|(id, _)| id).collect();
        assert_eq!(offered, built_in);
        assert_eq!(offered.len(), THEMES.len());
        for id in THEMES {
            assert!(!theme_description(id).is_empty(), "{id}");
        }
        assert!(product()["tagline"].is_string() && product()["copyright"].is_string());
    }
}
