use super::{Palette, Settings};
use gpui::App;
use lunport_terminal_replay::colors::{Preset, preset};

pub(super) fn terminal(cx: &App) -> (&'static Preset, bool) {
    let s = cx.global::<Settings>();
    let values = &s.document.values;
    let dark = values.terminal_mode.unwrap_or_default().dark(s.prefs.mode.dark(s.system));
    (preset(values.color_theme.as_deref()), dark)
}

pub(super) fn palette(dark: bool) -> Palette {
    let c = preset(None).surfaces.get(dark);
    Palette {
        background: c.background.0,
        surface: c.card.0,
        text: c.foreground.0,
        muted: c.muted_foreground.0,
        border: c.border.0,
        selected: c.sidebar_accent.0,
        hover: c.accent.0,
        error: c.destructive.0,
    }
}

#[cfg(feature = "owned-core")]
pub(super) fn apply_components(dark: bool, cx: &mut App) {
    let c = preset(None).surfaces.get(dark);
    let t = &mut cx.global_mut::<gpui_component::Theme>().colors;
    macro_rules! use_color {
        ($role:ident => $($field:ident),+) => {{
            let value = gpui::rgb(c.$role.0).into();
            $(t.$field = value;)+
        }};
    }
    use_color!(background => background, list, table, tab_bar, title_bar, danger_foreground, success_foreground);
    use_color!(card => group_box, accordion, secondary, tab_active, list_even, table_even, switch_thumb);
    use_color!(foreground => foreground, accent_foreground, group_box_foreground, popover_foreground,
        secondary_foreground, tab_active_foreground, sidebar_foreground, sidebar_accent_foreground);
    use_color!(muted => muted, list_head, table_head, tab, switch, description_list_label);
    use_color!(muted_foreground => muted_foreground, table_head_foreground, tab_foreground, description_list_label_foreground);
    use_color!(accent => accent, accordion_hover, list_hover, secondary_hover, table_hover);
    use_color!(primary => primary, primary_hover, primary_active, ring, caret, link, link_hover, link_active,
        list_active_border, table_active_border, progress_bar, slider_bar, sidebar_primary);
    use_color!(primary_foreground => primary_foreground, sidebar_primary_foreground);
    use_color!(border => border, table_row_border, title_bar_border, window_border, sidebar_border);
    use_color!(input => input, scrollbar_thumb);
    use_color!(popover => popover);
    use_color!(sidebar => sidebar);
    use_color!(sidebar_accent => sidebar_accent, secondary_active, list_active, table_active);
    use_color!(destructive => danger, danger_hover, danger_active);
    use_color!(success => success, success_hover, success_active);
    use_color!(warning => warning, warning_hover, warning_active);
    use_color!(warning_foreground => warning_foreground);
    t.selection = gpui::Hsla::from(gpui::rgb(c.primary.0)).opacity(0.32);
}

pub(super) fn blink_enabled(user: bool, motion: Option<&str>, system_reduced: bool) -> bool {
    user && motion != Some("reduced") && !system_reduced
}

#[cfg(all(feature = "owned-core", target_os = "macos"))]
fn system_reduced() -> bool {
    use objc2::{
        class, msg_send,
        runtime::{AnyObject, Bool},
    };
    // Both AppKit selectors are read on GPUI's main thread.
    unsafe {
        let workspace: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
        let reduced: Bool = msg_send![workspace, accessibilityDisplayShouldReduceMotion];
        reduced.as_bool()
    }
}

#[cfg(all(feature = "owned-core", windows))]
fn system_reduced() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW,
    };
    let mut animations: i32 = 1;
    // SPI_GETCLIENTAREAANIMATION writes a BOOL to pvParam.
    unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            (&mut animations as *mut i32).cast(),
            0,
        ) != 0
            && animations == 0
    }
}

#[cfg(all(feature = "owned-core", any(target_os = "macos", windows)))]
pub(super) fn watch_motion(cx: &mut App) {
    super::set_system_motion(system_reduced(), cx);
    cx.spawn(async |cx| {
        loop {
            cx.background_executor()
                .timer(std::time::Duration::from_secs(2))
                .await;
            if cx
                .update(|cx| super::set_system_motion(system_reduced(), cx))
                .is_err()
            {
                break;
            }
        }
    })
    .detach();
}

/// What GTK and the desktop portal last reported on Linux. Either one asking for less motion is enough.
#[cfg(any(test, all(feature = "owned-core", target_os = "linux")))]
#[derive(Clone, Copy, Default)]
struct LinuxMotion {
    toolkit: bool,
    portal: bool,
}

#[cfg(any(test, all(feature = "owned-core", target_os = "linux")))]
impl LinuxMotion {
    fn reduced(self) -> bool {
        self.toolkit || self.portal
    }
}

/// The portal's `reduced-motion` setting: 1 asks for reduced motion and 0 states no preference. A desktop
/// without the setting, and a value this version does not know, count as no preference.
#[cfg(any(test, all(feature = "owned-core", target_os = "linux")))]
fn portal_reduced(value: Option<u32>) -> bool {
    value == Some(1)
}

#[cfg(all(feature = "owned-core", target_os = "linux"))]
impl gpui::Global for LinuxMotion {}

#[cfg(all(feature = "owned-core", target_os = "linux"))]
fn report_motion(cx: &mut App, change: impl FnOnce(&mut LinuxMotion)) {
    let mut motion = cx.try_global::<LinuxMotion>().copied().unwrap_or_default();
    change(&mut motion);
    cx.set_global(motion);
    super::set_system_motion(motion.reduced(), cx);
}

/// GTK's `gtk-enable-animations`, which follows the GNOME `enable-animations` setting.
#[cfg(all(feature = "owned-core", target_os = "linux"))]
pub(super) fn toolkit_motion(reduced: bool, cx: &mut App) {
    report_motion(cx, |motion| motion.toolkit = reduced);
}

/// Follows `reduced-motion` in the desktop portal's `org.freedesktop.appearance` settings.
#[cfg(all(feature = "owned-core", target_os = "linux"))]
pub(super) fn watch_motion(cx: &mut App) {
    use ashpd::desktop::settings::Settings as Portal;
    use futures_util::StreamExt;
    const NAMESPACE: &str = "org.freedesktop.appearance";
    const KEY: &str = "reduced-motion";
    cx.spawn(async |cx| {
        let Ok(portal) = Portal::new().await else {
            return;
        };
        // Listen before the first read so a change between the two is not missed.
        let changes = portal
            .receive_setting_changed_with_args::<u32>(NAMESPACE, KEY)
            .await;
        let current = portal.read::<u32>(NAMESPACE, KEY).await.ok();
        if cx
            .update(|cx| report_motion(cx, |motion| motion.portal = portal_reduced(current)))
            .is_err()
        {
            return;
        }
        let Ok(changes) = changes else {
            return;
        };
        futures_util::pin_mut!(changes);
        while let Some(value) = changes.next().await {
            let reduced = portal_reduced(value.ok());
            if cx
                .update(|cx| report_motion(cx, |motion| motion.portal = reduced))
                .is_err()
            {
                break;
            }
        }
    })
    .detach();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_modes_and_palettes_are_independent_of_app_surfaces() {
        use super::super::preferences::TerminalMode;
        for app_dark in [false, true] {
            let app = palette(app_dark);
            assert_eq!(app.background, if app_dark { 0x111214 } else { 0xf6f7f9 });
            for (mode, dark) in [
                (TerminalMode::App, app_dark),
                (TerminalMode::Light, false),
                (TerminalMode::Dark, true),
            ] {
                assert_eq!(mode.dark(app_dark), dark);
                for (_, theme) in lunport_terminal_replay::colors::presets() {
                    let terminal = crate::paint::TerminalStyle::from_preset(14., mode.dark(app_dark), theme);
                    assert_eq!(terminal.background, theme.surfaces.get(dark).background.0);
                    assert_eq!(terminal.text, theme.surfaces.get(dark).foreground.0);
                }
            }
        }
        assert!(std::ptr::eq(preset(Some("unknown")), preset(None)));
    }

    #[test]
    fn the_user_and_system_can_each_keep_the_cursor_steady() {
        assert!(blink_enabled(true, Some("system"), false));
        assert!(!blink_enabled(false, Some("system"), false));
        assert!(!blink_enabled(true, Some("reduced"), false));
        assert!(!blink_enabled(true, Some("system"), true));
    }

    #[test]
    fn linux_reduces_motion_when_the_portal_or_the_toolkit_asks_for_it() {
        assert!(portal_reduced(Some(1)));
        for no_preference in [None, Some(0), Some(2), Some(u32::MAX)] {
            assert!(!portal_reduced(no_preference));
        }
        let mut motion = LinuxMotion::default();
        assert!(!motion.reduced());
        motion.portal = portal_reduced(Some(1));
        assert!(motion.reduced());
        motion.toolkit = true;
        motion.portal = portal_reduced(Some(0));
        assert!(motion.reduced());
        motion.toolkit = false;
        assert!(!motion.reduced());
    }
}
