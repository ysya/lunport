//! Shared application and ANSI colors from the desktop's built-in themes.
use serde::Deserialize;
use std::{collections::BTreeMap, sync::LazyLock};

#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
pub struct Color(pub u32);

impl TryFrom<String> for Color {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value
            .strip_prefix('#')
            .filter(|s| s.len() == 6)
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .map(Self)
            .ok_or("expected a six-digit RGB color")
    }
}

#[derive(Deserialize)]
pub struct Surfaces {
    #[serde(rename = "--background")]
    pub background: Color,
    #[serde(rename = "--foreground")]
    pub foreground: Color,
    #[serde(rename = "--card")]
    pub card: Color,
    #[serde(rename = "--popover")]
    pub popover: Color,
    #[serde(rename = "--muted")]
    pub muted: Color,
    #[serde(rename = "--muted-foreground")]
    pub muted_foreground: Color,
    #[serde(rename = "--accent")]
    pub accent: Color,
    #[serde(rename = "--primary")]
    pub primary: Color,
    #[serde(rename = "--primary-foreground")]
    pub primary_foreground: Color,
    #[serde(rename = "--border")]
    pub border: Color,
    #[serde(rename = "--input")]
    pub input: Color,
    #[serde(rename = "--success")]
    pub success: Color,
    #[serde(rename = "--destructive")]
    pub destructive: Color,
    #[serde(rename = "--warning")]
    pub warning: Color,
    #[serde(rename = "--warning-foreground")]
    pub warning_foreground: Color,
    #[serde(rename = "--sidebar")]
    pub sidebar: Color,
    #[serde(rename = "--sidebar-accent")]
    pub sidebar_accent: Color,
}

#[derive(Deserialize)]
pub struct Modes<T> {
    pub light: T,
    pub dark: T,
}
impl<T> Modes<T> {
    pub fn get(&self, dark: bool) -> &T {
        if dark { &self.dark } else { &self.light }
    }
}

#[derive(Deserialize)]
pub struct Preset {
    pub name: String,
    #[serde(flatten)]
    pub surfaces: Modes<Surfaces>,
    pub ansi: Modes<[Color; 16]>,
}

static PRESETS: LazyLock<BTreeMap<String, Preset>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../src/lib/color-presets.json"))
        .expect("valid built-in color themes")
});

pub fn presets() -> impl Iterator<Item = (&'static str, &'static Preset)> {
    // Keep the original theme first when offering the built-in alternatives.
    std::iter::once(("lunport", &PRESETS["lunport"])).chain(
        PRESETS
            .iter()
            .filter(|(id, _)| id.as_str() != "lunport")
            .map(|(id, p)| (id.as_str(), p)),
    )
}

pub fn preset(id: Option<&str>) -> &'static Preset {
    id.and_then(|key| PRESETS.get(key))
        .unwrap_or(&PRESETS["lunport"])
}
