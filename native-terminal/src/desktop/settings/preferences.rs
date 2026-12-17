#[cfg(feature = "owned-core")]
use crate::i18n::tr;
use super::{Mode, Preferences, Settings, refresh};
use gpui::App;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Default, Deserialize, Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Channel {
    #[default]
    Stable,
    Beta,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum TerminalMode {
    #[default]
    App,
    Light,
    Dark,
}

impl TerminalMode {
    pub(super) fn dark(self, app_dark: bool) -> bool {
        match self {
            Self::App => app_dark,
            Self::Light => false,
            Self::Dark => true,
        }
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Values {
    pub language: Option<crate::i18n::Language>,
    pub theme: Option<Mode>,
    pub terminal_font_size: Option<u8>,
    pub scrollback_mib: Option<u8>,
    pub font_size: Option<u8>,
    pub confirm_terminal_close: Option<bool>,
    pub terminal_cursor_blink: Option<bool>,
    pub terminal_auto_reconnect: Option<bool>,
    pub terminal_mode: Option<TerminalMode>,
    pub color_theme: Option<String>,
    pub motion: Option<String>,
    pub show_host_tags: Option<bool>,
    pub tray_visible: Option<bool>,
    pub close_to_tray: Option<bool>,
    pub close_workspace_on_last_tab: Option<bool>,
    pub global_hotkey: Option<bool>,
    pub new_tab_connect: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "terminal_id"
    )]
    pub terminal_id: Option<Option<String>>,
    pub auto_check_updates: Option<bool>,
    pub update_channel: Option<Channel>,
}

// A stored null selects the system terminal; a missing key retains the application default.
fn terminal_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(Some)
}

impl Values {
    pub(super) fn resolved(&self) -> Preferences {
        Preferences {
            mode: self.theme.unwrap_or_default(),
            font_size: self.terminal_font_size.unwrap_or(14),
            history_mib: self.scrollback_mib.unwrap_or(8),
        }
    }

    #[cfg(feature = "owned-core")]
    fn merge_legacy(&mut self, old: Self) {
        macro_rules! import {
            ($($field:ident),+) => { $(if self.$field.is_none() { self.$field = old.$field; })+ };
        }
        import!(
            language,
            theme,
            terminal_font_size,
            auto_check_updates,
            update_channel,
            font_size,
            confirm_terminal_close,
            terminal_cursor_blink,
            color_theme,
            motion,
            show_host_tags,
            tray_visible,
            close_to_tray,
            global_hotkey,
            new_tab_connect,
            terminal_id
        );
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Document {
    version: u8,
    imported: bool,
    pub values: Values,
}

impl Default for Document {
    fn default() -> Self {
        Self {
            version: 1,
            imported: false,
            values: Values::default(),
        }
    }
}

#[cfg(feature = "owned-core")]
impl Document {
    fn parse(text: &str) -> Result<Self, String> {
        let document = serde_json::from_str::<Self>(text)
            .map_err(|_| tr("The native preferences file cannot be read."))?;
        if document.version != 1
            || document
                .values
                .font_size
                .is_some_and(|v| !(13..=17).contains(&v))
            || document
                .values
                .terminal_font_size
                .is_some_and(|v| !(10..=24).contains(&v))
            || document
                .values
                .scrollback_mib
                .is_some_and(|v| ![1, 4, 8].contains(&v))
        {
            return Err(tr("The native preferences file uses an unsupported format.").into());
        }
        Ok(document)
    }
}

pub(super) fn change(cx: &mut App, edit: impl FnOnce(&mut Values)) -> Result<(), String> {
    let mut next = cx.global::<Settings>().document.clone();
    edit(&mut next.values);
    commit(cx, next)
}

fn commit(cx: &mut App, next: Document) -> Result<(), String> {
    #[cfg(feature = "owned-core")]
    {
        let settings = cx.global::<Settings>();
        if let Some(reason) = &settings.load_error {
            return Err(reason.clone());
        }
        if let Some(core) = &settings.owner {
            let json = serde_json::to_string_pretty(&next)
                .map_err(|_| tr("Could not encode native preferences."))?;
            core.save_window_preferences(&json)?;
        }
    }
    let settings = cx.global_mut::<Settings>();
    settings.prefs = next.values.resolved();
    settings.document = next;
    super::apply_language(cx);
    #[cfg(feature = "owned-core")]
    crate::system::apply_preferences(cx);
    refresh(cx);
    Ok(())
}

#[cfg(feature = "owned-core")]
pub(super) fn load(cx: &mut App) {
    let Some(owner) = &cx.global::<Settings>().owner else {
        return;
    };
    let loaded = owner
        .load_window_preferences()
        .and_then(|raw| raw.as_deref().map(Document::parse).transpose());
    let doc = match loaded {
        Ok(doc) => doc.unwrap_or_default(),
        Err(error) => {
            let settings = cx.global_mut::<Settings>();
            settings.load_error = Some(error.clone());
            settings.notice = Some(error);
            return;
        }
    };
    let settings = cx.global_mut::<Settings>();
    settings.prefs = doc.values.resolved();
    let imported = doc.imported;
    settings.document = doc;
    super::apply_language(cx);
    crate::system::apply_preferences(cx);
    if imported {
        crate::updates::preferences_ready(cx);
        return;
    }
    let read = cx
        .background_executor()
        .spawn(async { lunport_service::desktop_core::preferences::import_legacy() });
    cx.spawn(async move |cx| {
        let result = read.await;
        let _ = cx.update(|cx| {
            // A confirmed file import can finish before the legacy reader.
            if cx.global::<Settings>().document.imported {
                return;
            }
            let result = result.and_then(|value| {
                let old: Values = serde_json::from_value(value)
                    .map_err(|_| tr("Could not decode earlier preferences."))?;
                let mut next = cx.global::<Settings>().document.clone();
                next.values.merge_legacy(old);
                next.imported = true;
                commit(cx, next)
            });
            match result {
                Ok(()) => crate::updates::preferences_ready(cx),
                Err(reason) => {
                    cx.global_mut::<Settings>().notice = Some(reason);
                    cx.refresh_windows();
                }
            }
        });
    })
    .detach();
}

#[cfg(feature = "owned-core")]
pub(super) fn read_transfer(text: &str) -> Result<Values, String> {
    #[derive(Deserialize)]
    struct Envelope {
        #[serde(default)]
        version: u64,
        state: serde_json::Value,
    }
    let envelope: Envelope =
        serde_json::from_str(text).map_err(|_| tr("Choose a Lunport preferences export."))?;
    if envelope.version > 1 {
        return Err(tr("This preferences export requires a newer version of Lunport.").into());
    }
    if !envelope.state.is_object() {
        return Err(tr("The preferences export has no settings object.").into());
    }
    let mut values: Values = serde_json::from_value(envelope.state)
        .map_err(|_| tr("The preferences export contains an invalid value."))?;
    if envelope.version == 0 {
        values.terminal_id = Some(Some("lunport".into()));
    }
    if values.font_size.is_some_and(|v| !(13..=17).contains(&v))
        || values
            .terminal_font_size
            .is_some_and(|v| !(10..=24).contains(&v))
        || values
            .scrollback_mib
            .is_some_and(|v| ![1, 4, 8].contains(&v))
        || values
            .terminal_id
            .as_ref()
            .and_then(Option::as_ref)
            .is_some_and(|s| s.len() > 128 || s.chars().any(char::is_control))
        || values
            .color_theme
            .as_deref()
            .is_some_and(|s| !lunport_terminal_replay::colors::presets().any(|(id, _)| id == s))
        || values
            .motion
            .as_deref()
            .is_some_and(|s| !["system", "reduced"].contains(&s))
    {
        return Err(tr("The preferences export contains an unsupported setting.").into());
    }
    Ok(values)
}

#[cfg(feature = "owned-core")]
pub(super) fn replace(values: Values, cx: &mut App) -> Result<(), String> {
    commit(
        cx,
        Document {
            version: 1,
            imported: true,
            values,
        },
    )?;
    crate::updates::preferences_ready(cx);
    Ok(())
}

#[cfg(feature = "owned-core")]
pub(super) fn transfer_json(cx: &App) -> Result<String, String> {
    let v = &cx.global::<Settings>().document.values;
    let prefs = v.resolved();
    let state = serde_json::json!({
        "language": v.language.unwrap_or_default(),
        "theme": prefs.mode, "terminalMode": v.terminal_mode.unwrap_or_default(),
        "terminalFontSize": prefs.font_size, "scrollbackMib": prefs.history_mib,
        "fontSize": v.font_size.unwrap_or(15), "confirmTerminalClose": v.confirm_terminal_close.unwrap_or(true),
        "terminalCursorBlink": v.terminal_cursor_blink.unwrap_or(true), "colorTheme": v.color_theme.as_deref().unwrap_or("lunport"),
        "motion": v.motion.as_deref().unwrap_or("system"), "showHostTags": v.show_host_tags.unwrap_or(true),
        "trayVisible": v.tray_visible.unwrap_or(true), "closeToTray": v.close_to_tray.unwrap_or(false),
        "closeWorkspaceOnLastTab": super::close_workspace_on_last_tab(cx),
        "globalHotkey": v.global_hotkey.unwrap_or(false), "newTabConnect": v.new_tab_connect.unwrap_or(false),
        "terminalId": v.terminal_id.clone().unwrap_or_else(|| Some("lunport".into())),
        "autoCheckUpdates": v.auto_check_updates.unwrap_or(true), "updateChannel": v.update_channel.unwrap_or_default(),
        "terminalAutoReconnect": v.terminal_auto_reconnect.unwrap_or(true),
    });
    serde_json::to_string_pretty(&serde_json::json!({"state": state, "version": 1}))
        .map_err(|e| e.to_string())
}

/// None chooses the native shell, Some(None) chooses the first installed terminal.
#[cfg(feature = "owned-core")]
pub(crate) fn external_terminal(cx: &App) -> Option<(Option<String>, bool)> {
    let v = &cx.global::<Settings>().document.values;
    match &v.terminal_id {
        None => None,
        Some(Some(id)) if id == "lunport" => None,
        Some(id) => Some((id.clone(), v.new_tab_connect.unwrap_or(false))),
    }
}

#[cfg(all(test, feature = "owned-core"))]
mod tests {
    use super::*;
    #[test]
    fn terminal_mode_survives_saving_and_import_and_older_palettes_follow_the_app() {
        let old = read_transfer(r#"{"version":1,"state":{"theme":"light","colorTheme":"nord"}}"#).unwrap();
        assert_eq!(old.terminal_mode.unwrap_or_default(), TerminalMode::App);
        assert_eq!(old.color_theme.as_deref(), Some("nord"));
        for mode in [TerminalMode::App, TerminalMode::Light, TerminalMode::Dark] {
            let mut doc = Document::default();
            doc.values.terminal_mode = Some(mode);
            let saved = serde_json::to_string(&doc).unwrap();
            assert_eq!(Document::parse(&saved).unwrap().values.terminal_mode, Some(mode));
            let export = serde_json::json!({"version": 1, "state": {"terminalMode": mode}});
            assert_eq!(read_transfer(&export.to_string()).unwrap().terminal_mode, Some(mode));
        }
        assert!(read_transfer(r#"{"version":1,"state":{"terminalMode":"invalid"}}"#).is_err());
    }

    #[test]
    fn closing_workspace_with_the_last_tab_is_opt_in_and_survives_saving_and_transfer() {
        let mut doc = Document::parse(r#"{"version":1,"imported":true,"values":{}}"#).unwrap();
        assert_eq!(doc.values.close_workspace_on_last_tab, None);
        for on in [true, false] {
            doc.values.close_workspace_on_last_tab = Some(on);
            let saved = serde_json::to_string(&doc).unwrap();
            assert_eq!(Document::parse(&saved).unwrap().values.close_workspace_on_last_tab, Some(on));
            let export = serde_json::json!({"version": 1, "state": {"closeWorkspaceOnLastTab": on}});
            assert_eq!(read_transfer(&export.to_string()).unwrap().close_workspace_on_last_tab, Some(on));
        }
    }

    #[test]
    fn the_automatic_reconnect_choice_is_unset_until_made_and_survives_saving_and_transfer() {
        let untouched = Document::parse(&serde_json::to_string(&Document::default()).unwrap());
        assert_eq!(untouched.unwrap().values.terminal_auto_reconnect, None);
        let mut doc = Document::default();
        doc.values.terminal_auto_reconnect = Some(false);
        let saved = serde_json::to_string(&doc).unwrap();
        assert!(saved.contains(r#""terminalAutoReconnect":false"#));
        let reopened = Document::parse(&saved).unwrap();
        assert_eq!(reopened.values.terminal_auto_reconnect, Some(false));
        let imported =
            read_transfer(r#"{"version":1,"state":{"terminalAutoReconnect":false}}"#).unwrap();
        assert_eq!(imported.terminal_auto_reconnect, Some(false));
        let earlier = read_transfer(r#"{"version":1,"state":{"theme":"dark"}}"#).unwrap();
        assert_eq!(earlier.terminal_auto_reconnect, None);
        assert!(read_transfer(r#"{"version":1,"state":{"terminalAutoReconnect":"no"}}"#).is_err());
    }
    #[test]
    fn transfer_accepts_legacy_defaults_and_validates_before_replacing() {
        let old = read_transfer(r#"{"state":{"theme":"light","terminalId":null}}"#).unwrap();
        assert_eq!(old.theme, Some(Mode::Light));
        assert_eq!(old.terminal_id, Some(Some("lunport".into())));
        let current =
            read_transfer(r#"{"version":1,"state":{"terminalId":null,"scrollbackMib":4}}"#)
                .unwrap();
        assert_eq!(current.terminal_id, Some(None));
        assert_eq!(current.scrollback_mib, Some(4));
        for raw in [
            r#"{"version":2,"state":{}}"#,
            r#"{"state":null}"#,
            r#"{"state":[]}"#,
            r#"{"state":{"fontSize":90}}"#,
        ] {
            assert!(read_transfer(raw).is_err());
        }
    }
    #[test]
    fn first_import_preserves_edits_and_survives_reopening() {
        let mut doc = Document::default();
        doc.values.theme = Some(Mode::System);
        doc.values.scrollback_mib = Some(1);
        let mut doc = Document::parse(&serde_json::to_string(&doc).unwrap()).unwrap();
        assert!(!doc.imported);
        let old = serde_json::from_value(serde_json::json!({"theme":"light","terminalFontSize":19,"autoCheckUpdates":false,"updateChannel":"beta","fontSize":16,"confirmTerminalClose":false,"terminalId":null,"colorTheme":"nord","motion":"reduced","trayVisible":true,"globalHotkey":false,"newTabConnect":true,"showHostTags":false,"terminalCursorBlink":false,"closeToTray":true})).unwrap();
        doc.values.merge_legacy(old);
        doc.imported = true;
        let doc = Document::parse(&serde_json::to_string(&doc).unwrap()).unwrap();
        assert!(doc.imported);
        assert_eq!(
            doc.values.resolved(),
            Preferences {
                mode: Mode::System,
                font_size: 19,
                history_mib: 1
            }
        );
        assert_eq!(doc.values.auto_check_updates, Some(false));
        assert_eq!(doc.values.update_channel, Some(Channel::Beta));
        assert_eq!(doc.values.font_size, Some(16));
        assert_eq!(doc.values.confirm_terminal_close, Some(false));
        assert_eq!(doc.values.terminal_id, Some(None));
        assert_eq!(doc.values.color_theme.as_deref(), Some("nord"));
        assert_eq!(doc.values.motion.as_deref(), Some("reduced"));
        assert_eq!(doc.values.show_host_tags, Some(false));
        assert_eq!(doc.values.terminal_cursor_blink, Some(false));
        assert_eq!(doc.values.tray_visible, Some(true));
        assert_eq!(doc.values.close_to_tray, Some(true));
        assert_eq!(doc.values.global_hotkey, Some(false));
        assert_eq!(doc.values.new_tab_connect, Some(true));
        assert!(Document::parse(r#"{"version":2,"imported":true,"values":{}}"#).is_err());
    }
}

#[cfg(all(test, feature = "owned-core"))]
#[test]
fn language_preferences_are_backward_compatible_and_validated() {
    use crate::i18n::Language;
    let prior = Document::parse(r#"{"version":1,"imported":false,"values":{"fontSize":16}}"#).unwrap();
    assert_eq!(prior.values.language.unwrap_or_default(), Language::English);
    assert_eq!(prior.values.font_size, Some(16));
    for lang in Language::ALL {
        let mut doc = prior.clone();
        doc.values.language = Some(lang);
        let saved = serde_json::to_string(&doc).unwrap();
        assert_eq!(Document::parse(&saved).unwrap().values.language, Some(lang));
    }
    assert!(read_transfer(r#"{"state":{"language":"unsupported"}}"#).is_err());
    assert_eq!(read_transfer(r#"{"state":{"language":"zh-Hant"}}"#).unwrap().language, Some(Language::Traditional));
    assert_eq!(read_transfer(r#"{"state":{"language":"zh-Hans"}}"#).unwrap().language, Some(Language::Simplified));
}
