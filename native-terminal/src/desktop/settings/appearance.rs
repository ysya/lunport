use super::{Palette, Settings};
use gpui::App;
use lunport_terminal_replay::colors::{Preset, preset};

pub(super) fn current(cx: &App) -> (&'static Preset, bool) {
    let s = cx.global::<Settings>();
    (
        preset(s.document.values.color_theme.as_deref()),
        s.prefs.mode.dark(s.system),
    )
}

pub(super) fn palette(preset: &Preset, dark: bool) -> Palette {
    let c = preset.surfaces.get(dark);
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
pub(super) fn apply_components(preset: &Preset, dark: bool, cx: &mut App) {
    let c = preset.surfaces.get(dark);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_surfaces_and_terminal_use_the_same_preset_in_both_modes() {
        use lunport_terminal_replay::colors::presets;
        let all = presets().collect::<Vec<_>>();
        assert_eq!(all.len(), 6);
        for (_, theme) in all {
            for dark in [false, true] {
                let app = palette(theme, dark);
                let terminal = crate::paint::TerminalStyle::from_preset(14., dark, theme);
                assert_eq!(
                    (terminal.text, terminal.background),
                    (app.text, app.background)
                );
            }
        }
        assert_eq!(palette(preset(Some("nord")), false).background, 0xeceff4);
        assert_eq!(
            palette(preset(Some("solarized")), true).background,
            0x002b36
        );
        assert!(std::ptr::eq(preset(Some("unknown")), preset(None)));
    }

    #[test]
    fn the_user_and_system_can_each_keep_the_cursor_steady() {
        assert!(blink_enabled(true, Some("system"), false));
        assert!(!blink_enabled(false, Some("system"), false));
        assert!(!blink_enabled(true, Some("reduced"), false));
        assert!(!blink_enabled(true, Some("system"), true));
    }
}
