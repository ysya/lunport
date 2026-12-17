//! Only UI literals are lookup keys. Values from users, remote systems and
//! terminal sessions are inserted after translation and are never parsed.
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, fmt::Display, sync::OnceLock};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) enum Language {
    #[default]
    #[serde(rename = "en")]
    English,
    #[serde(rename = "ja")]
    Japanese,
    #[serde(rename = "ko")]
    Korean,
    #[serde(rename = "zh-TW", alias = "zh-Hant")]
    Traditional,
    #[serde(rename = "zh-CN", alias = "zh-Hans")]
    Simplified,
}

impl Language {
    pub(crate) const ALL: [Self; 5] = [
        Self::English,
        Self::Japanese,
        Self::Korean,
        Self::Traditional,
        Self::Simplified,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::English => "English",
            Self::Japanese => "日本語",
            Self::Korean => "한국어",
            Self::Traditional => "繁體中文",
            Self::Simplified => "简体中文",
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Japanese => "ja",
            Self::Korean => "ko",
            Self::Traditional => "zh-TW",
            Self::Simplified => "zh-CN",
        }
    }

    pub(crate) fn current() -> Self {
        let code = gpui_component::locale();
        Self::ALL
            .into_iter()
            .find(|lang| lang.code() == &*code)
            .unwrap_or_default()
    }

    pub(crate) fn apply(self, cx: &mut gpui::App) -> bool {
        if self == Self::current() {
            return false;
        }
        gpui_component::set_locale(self.code());
        cx.set_global(self);
        true
    }

    pub(crate) fn translate(self, key: &str) -> &str {
        let column = match self {
            Self::English => return key,
            Self::Japanese => 0,
            Self::Korean => 1,
            Self::Traditional => 2,
            Self::Simplified => 3,
        };
        catalog().get(key).map_or(key, |row| row[column].as_str())
    }
}

impl gpui::Global for Language {}

/// A language change updates the hint without replacing the input or its contents.
pub(crate) fn input(
    key: &'static str,
    window: &mut gpui::Window,
    cx: &mut gpui::Context<gpui_component::input::InputState>,
) -> gpui_component::input::InputState {
    cx.observe_global_in::<Language>(window, move |input, window, cx| {
        input.set_placeholder(tr(key), window, cx);
    })
    .detach();
    gpui_component::input::InputState::new(window, cx).placeholder(tr(key))
}

// The columns follow Language::ALL after the English key: ja, ko, zh-TW, zh-CN.
type Catalog = HashMap<String, [String; 4]>;
const TRANSLATIONS: &str = include_str!("i18n.json");

fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| serde_json::from_str(TRANSLATIONS).expect("invalid UI translations"))
}

pub(crate) fn tr(key: &str) -> &str {
    Language::current().translate(key)
}

pub(crate) fn message(key: &str, args: &[&dyn Display]) -> String {
    use std::fmt::Write;
    let mut rest = tr(key);
    let mut out = String::with_capacity(rest.len());
    while let Some((prefix, tail)) = rest.split_once('{') {
        let Some((index, suffix)) = tail.split_once('}') else {
            break;
        };
        let Some(arg) = index.parse::<usize>().ok().and_then(|i| args.get(i)) else {
            break;
        };
        out.push_str(prefix);
        write!(out, "{arg}").unwrap();
        rest = suffix;
    }
    out.push_str(rest);
    out
}

#[cfg(feature = "owned-core")]
pub(crate) fn host_count(count: usize) -> String {
    message(if count == 1 { "{0} host" } else { "{0} hosts" }, &[&count])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arguments(s: &str) -> Vec<usize> {
        let mut indices = s
            .split('{')
            .skip(1)
            .map(|part| part.split_once('}').unwrap().0.parse::<usize>().unwrap())
            .collect::<Vec<_>>();
        indices.sort_unstable();
        indices
    }

    #[test]
    fn every_language_has_the_same_messages_and_arguments() {
        assert_eq!(catalog().len(), TRANSLATIONS.lines().count() - 2);
        for (language, title) in Language::ALL
            .into_iter()
            .zip(["Language", "言語", "언어", "語言", "语言"])
        {
            assert_eq!(language.translate("Language"), title);
        }
        for (key, row) in catalog() {
            let expected = arguments(key);
            assert_eq!(expected, (0..expected.len()).collect::<Vec<_>>(), "{key}");
            for value in row {
                assert!(!value.trim().is_empty(), "{key}");
                assert!(
                    !value.contains(['\u{202e}', '\u{202d}', '\u{200b}']),
                    "{key}"
                );
                assert_eq!(arguments(value), expected, "{key} -> {value}");
                assert_eq!(
                    value.matches('\n').count(),
                    key.matches('\n').count(),
                    "{key}"
                );
                for term in [
                    "Lunport",
                    "SSH",
                    "SQL",
                    "tmux",
                    "MCP",
                    "gcloud",
                    "OpenSSH",
                    "known_hosts",
                    "sudo",
                ] {
                    if key.contains(term) {
                        assert!(value.contains(term), "{term} missing in {key} -> {value}");
                    }
                }
                assert_eq!(value.matches('}').count(), expected.len(), "{value}");
            }
        }
    }

    #[test]
    fn inserts_each_argument_once_and_preserves_unknown_text() {
        assert_eq!(message("{1} {0}", &[&"Copy", &"{0}"]), "{0} Copy");
        for lang in Language::ALL {
            assert_eq!(lang.translate("frank@example.com"), "frank@example.com");
            assert_eq!(serde_json::to_value(lang).unwrap(), lang.code());
        }
    }
}
